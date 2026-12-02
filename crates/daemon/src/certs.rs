use std::path::Path;

use anyhow::{bail, Context, Result};
use berth_core::envfile::atomic_write_secret_file;
use chrono::{DateTime, Utc};
use tokio::process::Command;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use crate::logs::JobLogWriter;

#[derive(Debug, Clone)]
pub struct CertCheckSummary {
    pub domains_covered: Vec<String>,
    pub not_after: DateTime<Utc>,
    pub days_remaining: i64,
}

/// Auto-discover leaf certificate, intermediate chain, and private key in `source_dir`,
/// verify domains, expiry, and key match, then install `fullchain.pem` and `key.pem`.
pub async fn install_certificates(
    source_dir: &Path,
    dest_dir: &Path,
    required_domains: &[String],
    log: &JobLogWriter,
) -> Result<CertCheckSummary> {
    if !source_dir.is_dir() {
        bail!("certificate directory not found: {}", source_dir.display());
    }

    let mut cert_pems: Vec<(String, pem::Pem)> = Vec::new();
    let mut key_pems: Vec<(String, pem::Pem)> = Vec::new();
    let mut pkcs12_files: Vec<String> = Vec::new();

    for entry in std::fs::read_dir(source_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        let lower = fname.to_ascii_lowercase();
        if lower.ends_with(".pfx") || lower.ends_with(".p12") {
            pkcs12_files.push(fname);
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        if raw.contains("ENCRYPTED PRIVATE KEY") || raw.contains("Proc-Type: 4,ENCRYPTED") {
            bail!(
                "private key '{}' is passphrase-encrypted. Decrypt it first:\n  openssl pkey -in {} -out key.pem",
                fname,
                path.display()
            );
        }
        if let Ok(blocks) = pem::parse_many(&raw) {
            for blk in blocks {
                match blk.tag() {
                    "CERTIFICATE" => cert_pems.push((fname.clone(), blk)),
                    "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
                        key_pems.push((fname.clone(), blk));
                    }
                    _ => {}
                }
            }
        }
    }

    if cert_pems.is_empty() && !pkcs12_files.is_empty() {
        bail!(
            "found PKCS#12 archive ({}) instead of PEM files. Convert it first:\n  openssl pkcs12 -in {} -nodes -out combined.pem",
            pkcs12_files.join(", "),
            pkcs12_files[0]
        );
    }
    if cert_pems.is_empty() {
        bail!(
            "no PEM CERTIFICATE blocks found in {}",
            source_dir.display()
        );
    }
    if key_pems.is_empty() {
        bail!("no PEM PRIVATE KEY block found in {}", source_dir.display());
    }

    // Separate leaf cert (not a CA) from intermediates
    let mut leaf: Option<(pem::Pem, DateTime<Utc>, Vec<String>)> = None;
    let mut intermediates: Vec<pem::Pem> = Vec::new();

    for (fname, blk) in cert_pems {
        let (_, parsed) = X509Certificate::from_der(blk.contents())
            .with_context(|| format!("invalid X.509 certificate in '{}'", fname))?;
        let is_ca = parsed
            .basic_constraints()
            .ok()
            .flatten()
            .map(|ext| ext.value.ca)
            .unwrap_or(false);
        if is_ca {
            intermediates.push(blk);
        } else {
            let not_after = DateTime::from_timestamp(parsed.validity().not_after.timestamp(), 0)
                .unwrap_or_else(Utc::now);
            let sans = extract_cert_names(&parsed);
            if leaf.is_none() {
                leaf = Some((blk, not_after, sans));
            } else {
                intermediates.push(blk);
            }
        }
    }

    let Some((leaf_pem, not_after, cert_names)) = leaf else {
        bail!("only CA certificates found; missing leaf server certificate");
    };

    let days_remaining = (not_after - Utc::now()).num_days();
    if days_remaining < 0 {
        bail!(
            "leaf certificate expired on {} ({} days ago)",
            not_after.format("%Y-%m-%d"),
            -days_remaining
        );
    }
    if days_remaining < 30 {
        log.line(format!(
            "WARNING: certificate expires in {} days ({})",
            days_remaining,
            not_after.format("%Y-%m-%d")
        ));
    }

    // Verify all required domains are covered by SAN/CN
    for domain in required_domains {
        if !cert_names
            .iter()
            .any(|pat| domain_matches_cert(domain, pat))
        {
            bail!(
                "certificate does not cover required domain '{}' (certificate names: {})",
                domain,
                cert_names.join(", ")
            );
        }
    }

    let (_, key_pem) = key_pems.remove(0);
    let leaf_text = pem::encode(&leaf_pem);
    let key_text = pem::encode(&key_pem);

    // Verify cert and private key match when openssl is available on host.
    verify_cert_key_pair_if_openssl(&leaf_text, &key_text).await?;

    let mut fullchain = leaf_text;
    for inter in &intermediates {
        fullchain.push_str(&pem::encode(inter));
    }

    std::fs::create_dir_all(dest_dir)?;
    let fullchain_path = dest_dir.join("fullchain.pem");
    let key_path = dest_dir.join("key.pem");

    // fullchain.pem can be 0644 (Caddy container reads it), key.pem written atomically
    let tmp_chain = dest_dir.join(".fullchain.pem.tmp");
    std::fs::write(&tmp_chain, fullchain.as_bytes())?;
    std::fs::rename(&tmp_chain, &fullchain_path)?;
    atomic_write_secret_file(&key_path, key_text.as_bytes())?;
    // Allow mounted Caddy container (readable by berth group / container) to read key.pem if needed
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640));
    }

    log.line(format!(
        "Installed certificate covering [{}] (valid for {} more days, until {})",
        cert_names.join(", "),
        days_remaining,
        not_after.format("%Y-%m-%d")
    ));

    Ok(CertCheckSummary {
        domains_covered: cert_names,
        not_after,
        days_remaining,
    })
}

/// Inspect installed `fullchain.pem` for a project and return remaining days until expiry.
pub fn installed_cert_days_remaining(caddy_dir: &Path, project: &str) -> Option<i64> {
    let path = caddy_dir.join("certs").join(project).join("fullchain.pem");
    let raw = std::fs::read_to_string(&path).ok()?;
    let blk = pem::parse(raw).ok()?;
    let (_, cert) = X509Certificate::from_der(blk.contents()).ok()?;
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)?;
    Some((not_after - Utc::now()).num_days())
}

fn extract_cert_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(dns) = gn {
                names.push(dns.to_ascii_lowercase());
            }
        }
    }
    if names.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                names.push(s.to_ascii_lowercase());
            }
        }
    }
    names
}

pub fn domain_matches_cert(domain: &str, pattern: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let p = pattern.trim().to_ascii_lowercase();
    if d == p {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some((label, rest)) = d.split_once('.') {
            return !label.is_empty() && rest == suffix;
        }
    }
    false
}

async fn verify_cert_key_pair_if_openssl(cert_pem: &str, key_pem: &str) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let c_path = tmp.path().join("cert.pem");
    let k_path = tmp.path().join("key.pem");
    std::fs::write(&c_path, cert_pem)?;
    std::fs::write(&k_path, key_pem)?;

    let Ok(c_pub) = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&c_path)
        .args(["-pubkey", "-noout"])
        .output()
        .await
    else {
        return Ok(());
    };
    if !c_pub.status.success() {
        return Ok(());
    }
    let k_pub = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&k_path)
        .arg("-pubout")
        .output()
        .await?;
    if !k_pub.status.success() {
        bail!(
            "private key could not be loaded by openssl: {}",
            String::from_utf8_lossy(&k_pub.stderr).trim()
        );
    }
    if c_pub.stdout != k_pub.stdout {
        bail!("certificate public key does NOT match the private key!");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::LogHub;

    #[test]
    fn wildcard_and_exact_domain_matching() {
        assert!(domain_matches_cert("app.site.dev", "app.site.dev"));
        assert!(domain_matches_cert("api.site.dev", "*.site.dev"));
        assert!(!domain_matches_cert("a.b.site.dev", "*.site.dev"));
        assert!(!domain_matches_cert("site.dev", "*.site.dev"));
    }

    #[tokio::test]
    async fn installs_valid_cert_and_rejects_mismatched_domain() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "app.mysite.dev".to_string(),
            "errors.mysite.dev".to_string(),
        ])
        .unwrap();
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let logs = tempfile::tempdir().unwrap();

        std::fs::write(src.path().join("weird-cert-name.crt"), cert.cert.pem()).unwrap();
        std::fs::write(
            src.path().join("random-key.txt"),
            cert.key_pair.serialize_pem(),
        )
        .unwrap();

        let hub = LogHub::new();
        let writer = hub.open_writer(logs.path(), "demo", "cert", 1).unwrap();

        let summary = install_certificates(
            src.path(),
            dst.path(),
            &["app.mysite.dev".into(), "errors.mysite.dev".into()],
            &writer,
        )
        .await
        .unwrap();
        assert!(summary.days_remaining > 0);
        assert!(dst.path().join("fullchain.pem").is_file());
        assert!(dst.path().join("key.pem").is_file());

        let err = install_certificates(
            src.path(),
            dst.path(),
            &["other.mysite.dev".into()],
            &writer,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("does not cover"));
    }
}
