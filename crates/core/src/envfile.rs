use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::manifest::{EnvScope, EnvVarKind, EnvVarSpec, Manifest};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvValidationError {
    pub key: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvDiffEntry {
    pub key: String,
    pub old_display: Option<String>,
    pub new_display: Option<String>,
    pub scope: EnvScope,
    pub sensitive: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TidyReport {
    pub filled_defaults: Vec<String>,
    pub generated_secrets: Vec<String>,
    pub recomputed_derived: Vec<String>,
    pub skipped_immutable: Vec<String>,
}

/// Parse a `.env` file into key -> value pairs. Supports `export KEY=VAL`, single/double quotes, comments.
pub fn parse_env(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = unquote_env_value(v.trim());
        map.insert(key.to_string(), val);
    }
    map
}

fn unquote_env_value(v: &str) -> String {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        inner
            .replace("\\\"", "\"")
            .replace("\\n", "\n")
            .replace("\\\\", "\\")
    } else if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

fn quote_env_value(v: &str) -> String {
    if v.is_empty() {
        return String::new();
    }
    let needs_quotes = v
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '$' | '\\'));
    if !needs_quotes {
        return v.to_string();
    }
    let escaped = v
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{}\"", escaped)
}

/// Generate a cryptographically random lowercase hex secret of `bytes` random bytes.
pub fn generate_hex_secret(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes.max(8)];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Determine whether a key should be masked in UI, diffs, and logs.
pub fn is_sensitive(key: &str, spec: Option<&EnvVarSpec>) -> bool {
    if let Some(s) = spec {
        if let Some(explicit) = s.sensitive {
            return explicit;
        }
        if matches!(s.kind, EnvVarKind::Secret | EnvVarKind::Password) {
            return true;
        }
    }
    let upper = key.to_ascii_uppercase();
    upper.ends_with("SECRET")
        || upper.ends_with("PASSWORD")
        || upper.ends_with("KEY")
        || upper.ends_with("TOKEN")
        || upper.contains("PASS_HASH")
}

/// Mask a sensitive value for display (never reveals full secret).
pub fn mask_value(val: &str) -> String {
    if val.is_empty() {
        return "(empty)".into();
    }
    if val.len() <= 6 {
        return "••••••".into();
    }
    let prefix: String = val.chars().take(3).collect();
    let suffix: String = val
        .chars()
        .rev()
        .take(2)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("{}••••{}", prefix, suffix)
}

/// Fill defaults, auto-generate missing secrets (respecting `immutable_after_init`), and recompute derived vars.
pub fn tidy_and_fill(
    values: &mut BTreeMap<String, String>,
    manifest: &Manifest,
    storage_initialized: bool,
) -> TidyReport {
    let mut report = TidyReport::default();

    // 1. Defaults & secrets
    for (key, spec) in &manifest.env {
        let is_missing = values.get(key).map(|v| v.trim().is_empty()).unwrap_or(true);
        match spec.kind {
            EnvVarKind::Secret if is_missing => {
                if spec.immutable_after_init && storage_initialized {
                    report.skipped_immutable.push(key.clone());
                } else {
                    let bytes = spec.bytes.unwrap_or(32);
                    values.insert(key.clone(), generate_hex_secret(bytes));
                    report.generated_secrets.push(key.clone());
                }
            }
            EnvVarKind::Secret | EnvVarKind::Password | EnvVarKind::Derived => {}
            _ if is_missing => {
                if let Some(def) = spec.default.as_deref().filter(|d| !d.trim().is_empty()) {
                    values.insert(key.clone(), def.to_string());
                    report.filled_defaults.push(key.clone());
                }
            }
            _ => {}
        }
    }

    // 2. Derived values (multi-pass until convergence, bounded by env count)
    let placeholder_re = Regex::new(r"\{\{([A-Z0-9_]+)\}\}").unwrap();
    let max_passes = manifest.env.len().max(1);
    for _ in 0..max_passes {
        let mut changed = false;
        for (key, spec) in &manifest.env {
            if spec.kind != EnvVarKind::Derived {
                continue;
            }
            let Some(tmpl) = &spec.template else {
                continue;
            };
            let mut all_present = true;
            let rendered = placeholder_re.replace_all(tmpl, |caps: &regex::Captures| {
                let dep = &caps[1];
                match values.get(dep) {
                    Some(v) if !v.trim().is_empty() => v.clone(),
                    _ => {
                        all_present = false;
                        String::new()
                    }
                }
            });
            if all_present {
                let next = rendered.into_owned();
                if values.get(key).map(String::as_str) != Some(next.as_str()) {
                    values.insert(key.clone(), next);
                    if !report.recomputed_derived.contains(key) {
                        report.recomputed_derived.push(key.clone());
                    }
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    report
}

/// Validate all `.env` values against the manifest schema.
pub fn validate_env(
    values: &BTreeMap<String, String>,
    manifest: &Manifest,
) -> Vec<EnvValidationError> {
    let mut errors = Vec::new();
    let domain_re = Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$").unwrap();
    let secret_char_re = Regex::new(r"^[A-Za-z0-9._~-]+$").unwrap();

    for (key, spec) in &manifest.env {
        let val = values.get(key).map(|s| s.trim()).unwrap_or("");
        match spec.kind {
            EnvVarKind::Optional => {}
            EnvVarKind::Required | EnvVarKind::Default => {
                if val.is_empty() {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: "value is required".into(),
                    });
                }
            }
            EnvVarKind::Domain => {
                if val.is_empty() {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: "domain is required".into(),
                    });
                } else {
                    let lower = val.to_ascii_lowercase();
                    if lower == "example.com" || lower.ends_with(".example.com") {
                        errors.push(EnvValidationError {
                            key: key.clone(),
                            message: "placeholder domain 'example.com' is not allowed".into(),
                        });
                    } else if !domain_re.is_match(&lower) {
                        errors.push(EnvValidationError {
                            key: key.clone(),
                            message: format!("'{}' is not a valid hostname", val),
                        });
                    }
                }
            }
            EnvVarKind::Url => {
                if val.is_empty() {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: "URL is required".into(),
                    });
                } else {
                    match Url::parse(val) {
                        Ok(u)
                            if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
                        }
                        _ => errors.push(EnvValidationError {
                            key: key.clone(),
                            message: format!("'{}' must be a valid http:// or https:// URL", val),
                        }),
                    }
                }
            }
            EnvVarKind::Registry => {
                if !val.is_empty() {
                    if val.ends_with('/') {
                        errors.push(EnvValidationError {
                            key: key.clone(),
                            message: "registry URL must not have a trailing '/'".into(),
                        });
                    } else {
                        match Url::parse(val) {
                            Ok(u)
                                if matches!(u.scheme(), "http" | "https")
                                    && u.host_str().is_some() => {}
                            _ => errors.push(EnvValidationError {
                                key: key.clone(),
                                message: format!(
                                    "'{}' must be a valid http:// or https:// URL",
                                    val
                                ),
                            }),
                        }
                    }
                }
            }
            EnvVarKind::Secret => {
                let min_len = spec.min_length.unwrap_or(16);
                if val.len() < min_len {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: format!("secret must be at least {} characters", min_len),
                    });
                } else if !secret_char_re.is_match(val) {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: "secret may only contain [A-Za-z0-9._~-] so DB URLs and JSON configs stay safe".into(),
                    });
                }
            }
            EnvVarKind::Password => {
                let min_len = spec.min_length.unwrap_or(12);
                if val.len() < min_len {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: format!("password must be at least {} characters", min_len),
                    });
                }
            }
            EnvVarKind::Enum => {
                let allowed = spec.values.as_deref().unwrap_or(&[]);
                if !allowed.iter().any(|v| v == val) {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: format!("must be one of: {}", allowed.join(", ")),
                    });
                }
            }
            EnvVarKind::Int => match val.parse::<i64>() {
                Ok(n) if n >= 0 => {}
                _ => errors.push(EnvValidationError {
                    key: key.clone(),
                    message: "must be a non-negative integer".into(),
                }),
            },
            EnvVarKind::Derived => {
                if val.is_empty() {
                    errors.push(EnvValidationError {
                        key: key.clone(),
                        message: "derived value is empty (fill referenced variables first)".into(),
                    });
                }
            }
        }
    }

    errors
}

/// Compute a deterministic SHA-256 fingerprint over `scope == Stack` variables only.
/// Editing `scope == Script` vars never dirties the applied fingerprint.
pub fn stack_fingerprint(values: &BTreeMap<String, String>, manifest: &Manifest) -> String {
    let mut hasher = Sha256::new();
    for (key, spec) in &manifest.env {
        if spec.scope != EnvScope::Stack {
            continue;
        }
        let val = values.get(key).map(String::as_str).unwrap_or("");
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        hasher.update(val.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Produce a masked diff between old and new `.env` maps.
pub fn diff_env(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
    manifest: &Manifest,
) -> Vec<EnvDiffEntry> {
    let mut all_keys: BTreeSet<&String> = old.keys().collect();
    all_keys.extend(new.keys());

    let mut entries = Vec::new();
    for key in all_keys {
        let ov = old.get(key);
        let nv = new.get(key);
        if ov == nv {
            continue;
        }
        let spec = manifest.env.get(key);
        let sensitive = is_sensitive(key, spec);
        let scope = spec.map(|s| s.scope).unwrap_or(EnvScope::Stack);
        let fmt =
            |opt: Option<&String>| opt.map(|s| if sensitive { mask_value(s) } else { s.clone() });
        entries.push(EnvDiffEntry {
            key: key.clone(),
            old_display: fmt(ov),
            new_display: fmt(nv),
            scope,
            sensitive,
        });
    }
    entries
}

/// Render a clean, grouped `.env` file preserving unknown custom keys.
pub fn render_env_file(values: &BTreeMap<String, String>, manifest: &Manifest) -> String {
    let mut groups: BTreeMap<String, Vec<(&String, &EnvVarSpec)>> = BTreeMap::new();
    for (k, spec) in &manifest.env {
        groups
            .entry(spec.group.clone())
            .or_default()
            .push((k, spec));
    }

    let mut out = String::from("# Managed by berth-deploy-tools\n");
    for (group, vars) in &groups {
        out.push_str(&format!("\n# === {} ===\n", group));
        for (key, spec) in vars {
            if let Some(desc) = &spec.description {
                out.push_str(&format!("# {}\n", desc));
            }
            let val = values.get(*key).map(String::as_str).unwrap_or("");
            out.push_str(&format!("{}={}\n", key, quote_env_value(val)));
        }
    }

    let custom: Vec<(&String, &String)> = values
        .iter()
        .filter(|(k, _)| !manifest.env.contains_key(*k))
        .collect();
    if !custom.is_empty() {
        out.push_str("\n# === Custom ===\n");
        for (key, val) in custom {
            out.push_str(&format!("{}={}\n", key, quote_env_value(val)));
        }
    }

    out
}

/// Atomically write a file with restrictive permissions (`0600` on Unix) via temp file + rename.
pub fn atomic_write_secret_file(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("target path has no parent directory")?;
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id()
    ));

    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(content)?;
        f.sync_all()?;
    }

    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc::parse_jsonc;

    fn test_manifest() -> Manifest {
        parse_jsonc(
            r#"{
              "schemaVersion": 1,
              "project": { "name": "demo" },
              "deploy": { "rolloutService": "app" },
              "ingress": { "mode": "off" },
              "storage": { "postgres": "off" },
              "env": {
                "DOMAIN": { "kind": "domain", "group": "Core", "scope": "stack" },
                "TLS_MODE": { "kind": "enum", "values": ["auto", "files"], "default": "auto", "group": "Core" },
                "POSTGRES_PASSWORD": { "kind": "secret", "bytes": 16, "immutableAfterInit": true, "group": "Database" },
                "PUBLIC_KEY": { "kind": "secret", "bytes": 8, "group": "Errors" },
                "SENTRY_DSN": { "kind": "derived", "template": "https://{{PUBLIC_KEY}}@{{DOMAIN}}/1", "group": "Errors" },
                "ALERT_WEBHOOK": { "kind": "optional", "scope": "script", "group": "Alerts" },
                "SYNC_MINUTES": { "kind": "int", "default": "30", "group": "Feed" }
              }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn tidy_fills_defaults_generates_secrets_and_derives() {
        let m = test_manifest();
        let mut vals = BTreeMap::new();
        vals.insert("DOMAIN".into(), "app.mysite.dev".into());

        let rep = tidy_and_fill(&mut vals, &m, false);
        assert_eq!(vals.get("TLS_MODE").unwrap(), "auto");
        assert_eq!(vals.get("SYNC_MINUTES").unwrap(), "30");
        assert!(rep.filled_defaults.contains(&"SYNC_MINUTES".to_string()));
        assert_eq!(vals.get("POSTGRES_PASSWORD").unwrap().len(), 32);
        assert!(vals
            .get("SENTRY_DSN")
            .unwrap()
            .ends_with("@app.mysite.dev/1"));
        assert!(rep.skipped_immutable.is_empty());
        assert!(validate_env(&vals, &m).is_empty());
    }

    #[test]
    fn int_validation_allows_zero_and_rejects_negative() {
        let m = test_manifest();
        let mut vals = BTreeMap::new();
        vals.insert("DOMAIN".into(), "app.mysite.dev".into());
        tidy_and_fill(&mut vals, &m, false);

        vals.insert("SYNC_MINUTES".into(), "0".into());
        assert!(validate_env(&vals, &m).is_empty());

        vals.insert("SYNC_MINUTES".into(), "-5".into());
        let errs = validate_env(&vals, &m);
        assert!(errs.iter().any(|e| e.key == "SYNC_MINUTES"));
    }

    #[test]
    fn respects_immutable_after_init() {
        let m = test_manifest();
        let mut vals = BTreeMap::new();
        vals.insert("DOMAIN".into(), "app.mysite.dev".into());
        let rep = tidy_and_fill(&mut vals, &m, true);
        assert!(rep
            .skipped_immutable
            .contains(&"POSTGRES_PASSWORD".to_string()));
        assert!(!vals.contains_key("POSTGRES_PASSWORD"));
    }

    #[test]
    fn rejects_example_com_and_bad_secret_chars() {
        let m = test_manifest();
        let mut vals = BTreeMap::new();
        vals.insert("DOMAIN".into(), "sub.example.com".into());
        vals.insert("TLS_MODE".into(), "auto".into());
        vals.insert("POSTGRES_PASSWORD".into(), "bad/pass?with@chars!".into());
        vals.insert("PUBLIC_KEY".into(), "0123456789abcdef".into());
        let errs = validate_env(&vals, &m);
        assert!(errs.iter().any(|e| e.key == "DOMAIN"));
        assert!(errs.iter().any(|e| e.key == "POSTGRES_PASSWORD"));
    }

    #[test]
    fn script_scope_does_not_change_stack_fingerprint() {
        let m = test_manifest();
        let mut a = BTreeMap::new();
        a.insert("DOMAIN".into(), "a.mysite.dev".into());
        a.insert("ALERT_WEBHOOK".into(), "https://one.test".into());
        let mut b = a.clone();
        b.insert("ALERT_WEBHOOK".into(), "https://two.test".into());
        assert_eq!(stack_fingerprint(&a, &m), stack_fingerprint(&b, &m));

        b.insert("DOMAIN".into(), "b.mysite.dev".into());
        assert_ne!(stack_fingerprint(&a, &m), stack_fingerprint(&b, &m));
    }

    #[test]
    fn roundtrips_rendered_env_file() {
        let m = test_manifest();
        let mut vals = BTreeMap::new();
        vals.insert("DOMAIN".into(), "app.mysite.dev".into());
        vals.insert("CUSTOM_NOTE".into(), "hello world #1".into());
        tidy_and_fill(&mut vals, &m, false);

        let text = render_env_file(&vals, &m);
        let reparsed = parse_env(&text);
        let mut expected = vals.clone();
        expected.insert("ALERT_WEBHOOK".into(), String::new());
        assert_eq!(expected, reparsed);
    }
}
