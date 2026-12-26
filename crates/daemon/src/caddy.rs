use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use berth_core::caddy_template::render_caddy_site;
use berth_core::manifest::{IngressConfig, Manifest};
use berth_core::server_config::ServerConfig;
use tokio::process::Command;

/// Ensure the shared external Docker network exists (`berth_edge`).
pub async fn ensure_edge_network(network: &str) -> Result<()> {
    let inspect = Command::new("docker")
        .args(["network", "inspect", network])
        .output()
        .await
        .context("failed to run docker network inspect")?;
    if inspect.status.success() {
        return Ok(());
    }
    let create = Command::new("docker")
        .args(["network", "create", network])
        .output()
        .await
        .context("failed to run docker network create")?;
    if !create.status.success() {
        bail!(
            "failed to create Docker network '{}': {}",
            network,
            String::from_utf8_lossy(&create.stderr).trim()
        );
    }
    Ok(())
}

/// Ensure the shared edge Caddy directories, root Caddyfile, and container are running.
pub async fn ensure_edge_caddy(config: &ServerConfig) -> Result<()> {
    ensure_edge_network(&config.edge_network).await?;

    let caddy_dir = config.caddy_dir();
    let sites_dir = caddy_dir.join("sites");
    let certs_dir = caddy_dir.join("certs");
    let data_dir = caddy_dir.join("data");
    let conf_dir = caddy_dir.join("config");
    for d in [&sites_dir, &certs_dir, &data_dir, &conf_dir] {
        std::fs::create_dir_all(d)?;
    }

    let root_caddyfile = caddy_dir.join("Caddyfile");
    let root_content = "# Managed by berth-deploy-tools\nimport /etc/caddy/sites/*.caddy\n";
    if std::fs::read_to_string(&root_caddyfile).ok().as_deref() != Some(root_content) {
        std::fs::write(&root_caddyfile, root_content)?;
    }

    // Check if container already exists and is running.
    let inspect = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{.State.Running}}",
            &config.caddy_container,
        ])
        .output()
        .await?;

    if inspect.status.success() {
        let running = String::from_utf8_lossy(&inspect.stdout).trim() == "true";
        if running {
            return Ok(());
        }
        // Container exists but stopped -> start it.
        let start = Command::new("docker")
            .args(["start", &config.caddy_container])
            .output()
            .await?;
        if start.status.success() {
            return Ok(());
        }
        // Remove broken container and recreate below.
        let _ = Command::new("docker")
            .args(["rm", "-f", &config.caddy_container])
            .output()
            .await;
    }

    let http_map = format!("{}:80", config.caddy_http_port);
    let https_map = format!("{}:443", config.caddy_https_port);
    let run = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &config.caddy_container,
            "--restart",
            "unless-stopped",
            "--network",
            &config.edge_network,
            "-p",
            &http_map,
            "-p",
            &https_map,
            "-v",
            &format!("{}:/etc/caddy/Caddyfile:ro", root_caddyfile.display()),
            "-v",
            &format!("{}:/etc/caddy/sites:ro", sites_dir.display()),
            "-v",
            &format!("{}:/etc/caddy/certs:ro", certs_dir.display()),
            "-v",
            &format!("{}:/data", data_dir.display()),
            "-v",
            &format!("{}:/config", conf_dir.display()),
            &config.caddy_image,
        ])
        .output()
        .await
        .context("failed to start shared edge Caddy container")?;

    if !run.status.success() {
        bail!(
            "failed to start edge Caddy '{}': {}",
            config.caddy_container,
            String::from_utf8_lossy(&run.stderr).trim()
        );
    }
    Ok(())
}

pub async fn is_edge_caddy_running(config: &ServerConfig) -> bool {
    let Ok(out) = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{.State.Running}}",
            &config.caddy_container,
        ])
        .output()
        .await
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
}

/// Render a project's Caddyfile site snippet, validate it with `caddy validate` in isolation
/// BEFORE swapping it into `/etc/caddy/sites/<project>.caddy`, then reload shared edge Caddy.
pub async fn sync_project_site(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    env: &BTreeMap<String, String>,
) -> Result<()> {
    sync_project_site_with_maintenance(config, repo_path, manifest, env, None).await
}

/// Render a project's Caddyfile (normal or 503 maintenance mode), validate in isolation, swap atomically, and reload.
pub async fn sync_project_site_with_maintenance(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    env: &BTreeMap<String, String>,
    maintenance_reason: Option<&str>,
) -> Result<()> {
    let IngressConfig::Caddy { caddy_template, .. } = &manifest.ingress else {
        remove_project_site(config, &manifest.project.name).await?;
        return Ok(());
    };

    ensure_edge_caddy(config).await?;

    let tmpl_path = repo_path.join(caddy_template);
    let tmpl = std::fs::read_to_string(&tmpl_path)
        .with_context(|| format!("failed to read Caddy template {}", tmpl_path.display()))?;
    let rendered = match maintenance_reason {
        Some(reason) => render_maintenance_caddy_site(&tmpl, manifest, env, reason)?,
        None => render_caddy_site(&tmpl, manifest, env)?,
    };

    let caddy_dir = config.caddy_dir();
    let sites_dir = caddy_dir.join("sites");
    let certs_dir = caddy_dir.join("certs");
    let staging_dir = caddy_dir.join("staging");
    std::fs::create_dir_all(&staging_dir)?;

    let candidate_file = staging_dir.join(format!("{}.caddy", manifest.project.name));
    std::fs::write(&candidate_file, &rendered)?;

    // Validate candidate snippet in isolation using caddy validate so a broken template never harms other sites!
    let validate = Command::new("docker")
        .args([
            "run",
            "--rm",
            "-v",
            &format!("{}:/etc/caddy/Caddyfile:ro", candidate_file.display()),
            "-v",
            &format!("{}:/etc/caddy/certs:ro", certs_dir.display()),
            &config.caddy_image,
            "caddy",
            "validate",
            "--config",
            "/etc/caddy/Caddyfile",
            "--adapter",
            "caddyfile",
        ])
        .output()
        .await
        .context("failed to run caddy validate")?;

    let _ = std::fs::remove_file(&candidate_file);

    if !validate.status.success() {
        bail!(
            "caddy validate rejected site config for '{}':\n{}",
            manifest.project.name,
            String::from_utf8_lossy(&validate.stderr).trim()
        );
    }

    let final_path = sites_dir.join(format!("{}.caddy", manifest.project.name));
    let tmp_final = sites_dir.join(format!(".{}.caddy.tmp", manifest.project.name));
    std::fs::write(&tmp_final, &rendered)?;
    std::fs::rename(&tmp_final, &final_path)?;

    reload_edge_caddy(config).await
}

pub async fn remove_project_site(config: &ServerConfig, project: &str) -> Result<()> {
    let site_path = config
        .caddy_dir()
        .join("sites")
        .join(format!("{}.caddy", project));
    if site_path.is_file() {
        std::fs::remove_file(&site_path)?;
        if is_edge_caddy_running(config).await {
            reload_edge_caddy(config).await?;
        }
    }
    Ok(())
}

pub async fn reload_edge_caddy(config: &ServerConfig) -> Result<()> {
    let out = Command::new("docker")
        .args([
            "exec",
            &config.caddy_container,
            "caddy",
            "reload",
            "--config",
            "/etc/caddy/Caddyfile",
            "--adapter",
            "caddyfile",
        ])
        .output()
        .await
        .context("failed to reload edge Caddy")?;
    if !out.status.success() {
        bail!(
            "caddy reload failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Render a Caddy 503 maintenance snippet for the project's primary domain while preserving
/// TLS configuration and any secondary non-app site blocks (e.g. `ERRORS_DOMAIN`).
///
/// Internal reasons (such as CVE IDs) are recorded only as a Caddyfile comment — never exposed
/// in the public 503 HTML response.
pub fn render_maintenance_caddy_site(
    template: &str,
    manifest: &Manifest,
    env: &BTreeMap<String, String>,
    reason: &str,
) -> Result<String> {
    let IngressConfig::Caddy {
        tls_mode_env,
        domains,
        ..
    } = &manifest.ingress
    else {
        bail!("project '{}' has ingress mode 'off'", manifest.project.name);
    };

    let primary_domain = domains
        .iter()
        .filter_map(|k| env.get(k))
        .map(|v| v.trim())
        .find(|v| !v.is_empty())
        .context("cannot enable maintenance mode: primary domain is missing in .env")?;

    let tls_mode = tls_mode_env
        .as_deref()
        .and_then(|k| env.get(k))
        .map(|s| s.trim())
        .unwrap_or("auto");

    let tls_line = match tls_mode {
        "files" => format!(
            "\ttls /etc/caddy/certs/{}/fullchain.pem /etc/caddy/certs/{}/key.pem\n",
            manifest.project.name, manifest.project.name
        ),
        "auto" | "" => String::new(),
        other => bail!(
            "unsupported TLS mode '{}' (expected 'auto' or 'files')",
            other
        ),
    };

    let safe_comment_reason: String = reason
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(240)
        .collect();

    let maintenance_html = r#"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Scheduled Security Maintenance</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0e14;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Inter,system-ui,sans-serif;padding:24px}main{max-width:480px;border:1px solid #232b3a;border-top:3px solid #e11d48;background:#111620;padding:32px;border-radius:10px;box-shadow:0 20px 50px rgba(0,0,0,.4)}h1{margin:0 0 10px;font-size:1.2rem;font-weight:650;color:#f1f5f9}p{margin:0;line-height:1.6;font-size:.92rem;color:#94a3b8}</style></head><body><main><h1>Scheduled Security Maintenance</h1><p>This service is temporarily offline while a security update is applied. Please try again shortly.</p></main></body></html>"#;

    let maintenance_block = format!(
        "# Maintenance active for '{}' (reason: {})\n{} {{\n{}\theader Content-Type \"text/html; charset=utf-8\"\n\theader Retry-After \"1800\"\n\theader Cache-Control \"no-store\"\n\trespond \"{}\" 503\n}}",
        manifest.project.name,
        if safe_comment_reason.trim().is_empty() {
            "operator maintenance"
        } else {
            safe_comment_reason.trim()
        },
        primary_domain,
        tls_line,
        maintenance_html,
    );

    let normal_rendered = render_caddy_site(template, manifest, env)?;
    let mut output_blocks = Vec::new();
    let mut replaced = false;

    let mut depth: i32 = 0;
    let mut cur = String::new();
    let mut header_line = String::new();
    let mut in_block = false;

    for line in normal_rendered.lines() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            header_line = trimmed.to_string();
            cur.clear();
            cur.push_str(line);
            cur.push('\n');
            depth = brace_delta(line);
            if depth > 0 {
                in_block = true;
            } else {
                output_blocks.push(cur.trim_end().to_string());
                cur.clear();
            }
        } else {
            cur.push_str(line);
            cur.push('\n');
            depth += brace_delta(line);
            if depth <= 0 {
                in_block = false;
                let header_tokens: Vec<&str> = header_line
                    .trim_end_matches('{')
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|t| !t.is_empty())
                    .collect();
                if header_tokens.contains(&primary_domain) {
                    output_blocks.push(maintenance_block.clone());
                    replaced = true;
                } else {
                    output_blocks.push(cur.trim_end().to_string());
                }
                cur.clear();
                header_line.clear();
            }
        }
    }

    if !replaced {
        output_blocks.insert(0, maintenance_block);
    }

    Ok(format!(
        "# Generated by berth-deploy-tools for project '{}' (MAINTENANCE MODE)\n{}\n",
        manifest.project.name,
        output_blocks.join("\n\n")
    ))
}

fn brace_delta(line: &str) -> i32 {
    let mut delta = 0i32;
    let mut in_quotes = false;
    let mut prev_escape = false;
    for ch in line.chars() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            prev_escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes {
            if ch == '#' {
                break;
            }
            if ch == '{' {
                delta += 1;
            } else if ch == '}' {
                delta -= 1;
            }
        }
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;
    use berth_core::jsonc::parse_jsonc;

    #[test]
    fn renders_maintenance_503_for_primary_domain_and_preserves_secondary() {
        let manifest: Manifest = parse_jsonc(
            r#"{
              "schemaVersion": 1,
              "project": { "name": "hut" },
              "deploy": { "rolloutService": "app" },
              "ingress": {
                "mode": "caddy",
                "expose": ["app", "error-viewer"],
                "caddyTemplate": "deploy/Caddyfile.tmpl",
                "tlsModeEnv": "TLS_MODE",
                "domains": ["DOMAIN", "ERRORS_DOMAIN"]
              },
              "storage": { "postgres": "off" },
              "env": {
                "DOMAIN": { "kind": "domain" },
                "ERRORS_DOMAIN": { "kind": "domain" },
                "TLS_MODE": { "kind": "enum", "values": ["auto", "files"], "default": "auto" }
              }
            }"#,
        )
        .unwrap();

        let mut env = BTreeMap::new();
        env.insert("DOMAIN".into(), "new.hut.ac.ir".into());
        env.insert("ERRORS_DOMAIN".into(), "errors.hut.ac.ir".into());
        env.insert("TLS_MODE".into(), "files".into());

        let tmpl = r#"{{DOMAIN}} {
  {{TLS}}
  reverse_proxy {{UPSTREAM.app}}:3000
}

{{ERRORS_DOMAIN}} {
  {{TLS}}
  reverse_proxy {{UPSTREAM.error-viewer}}:8000
}"#;

        let out =
            render_maintenance_caddy_site(tmpl, &manifest, &env, "KEV CVE-2026-9999").unwrap();
        assert!(out.contains("new.hut.ac.ir {"));
        assert!(out.contains("tls /etc/caddy/certs/hut/fullchain.pem /etc/caddy/certs/hut/key.pem"));
        assert!(out.contains("header Retry-After \"1800\""));
        assert!(out.contains("header Cache-Control \"no-store\""));
        assert!(out.contains("503"));
        // Secondary domain preserved intact
        assert!(out.contains("errors.hut.ac.ir {"));
        assert!(out.contains("reverse_proxy hut--error-viewer:8000"));
        // Primary app upstream is replaced
        assert!(!out.contains("reverse_proxy hut--app:3000"));
        // Public HTML body does not expose the CVE ID
        let respond_line = out.lines().find(|l| l.contains("respond ")).unwrap();
        assert!(!respond_line.contains("CVE-2026-9999"));
    }
}
