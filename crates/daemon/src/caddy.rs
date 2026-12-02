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
    let IngressConfig::Caddy { caddy_template, .. } = &manifest.ingress else {
        remove_project_site(config, &manifest.project.name).await?;
        return Ok(());
    };

    ensure_edge_caddy(config).await?;

    let tmpl_path = repo_path.join(caddy_template);
    let tmpl = std::fs::read_to_string(&tmpl_path)
        .with_context(|| format!("failed to read Caddy template {}", tmpl_path.display()))?;
    let rendered = render_caddy_site(&tmpl, manifest, env)?;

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
