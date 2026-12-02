use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::logs::JobLogWriter;

const REPO_API: &str = "https://api.github.com/repos/tofangstz/berth-deploy-tools/releases/latest";

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Check GitHub Releases for a newer Linux static binary of `berth-deploy` and atomically swap it in place.
pub async fn perform_self_update(log: &JobLogWriter) -> Result<String> {
    let current_ver = env!("CARGO_PKG_VERSION");
    let arch = std::env::consts::ARCH;
    let expected_asset = match arch {
        "x86_64" => "berth-deploy-linux-x86_64",
        "aarch64" => "berth-deploy-linux-aarch64",
        other => bail!("unsupported architecture '{}' for self-update", other),
    };

    log.section(&format!(
        "Checking GitHub Releases (current v{})",
        current_ver
    ));
    let client = reqwest::Client::builder()
        .user_agent(format!("berth-deploy-tools/{}", current_ver))
        .build()?;
    let resp = client.get(REPO_API).send().await?;
    if !resp.status().is_success() {
        bail!("GitHub Releases API returned HTTP {}", resp.status());
    }
    let rel: GhRelease = resp.json().await?;
    let latest_ver = rel.tag_name.trim_start_matches('v');

    if latest_ver == current_ver {
        let msg = format!("Already on latest version v{}", current_ver);
        log.line(&msg);
        return Ok(msg);
    }

    let Some(asset) = rel.assets.iter().find(|a| a.name == expected_asset) else {
        bail!(
            "release {} does not contain asset '{}'",
            rel.tag_name,
            expected_asset
        );
    };

    log.line(format!(
        "Downloading {} ({})...",
        rel.tag_name, asset.browser_download_url
    ));
    let bytes = client
        .get(&asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let current_exe =
        std::env::current_exe().context("cannot determine current executable path")?;
    let parent = current_exe
        .parent()
        .unwrap_or_else(|| Path::new("/usr/local/bin"));
    let tmp_path = parent.join(".berth-deploy.new");

    std::fs::write(&tmp_path, &bytes).with_context(|| {
        format!(
            "failed to write new binary to {} (check write permissions)",
            tmp_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp_path, &current_exe)?;

    let msg = format!(
        "Updated berth-deploy v{} -> {}. Restart daemon: sudo systemctl restart berth-deploy-tools",
        current_ver, rel.tag_name
    );
    log.line(&msg);
    Ok(msg)
}
