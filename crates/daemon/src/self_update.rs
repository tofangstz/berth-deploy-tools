use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::logs::JobLogWriter;

const REPO_API: &str = "https://api.github.com/repos/tofangstz/berth-deploy-tools/releases/latest";
const SERVICE_NAME: &str = "berth-deploy-tools.service";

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

#[derive(Debug, Clone)]
pub struct SelfUpdateOutcome {
    pub updated: bool,
    pub from_version: String,
    pub to_version: String,
    pub daemon_restarted: bool,
    pub message: String,
}

/// Check GitHub Releases for a newer Linux static binary of `berth-deploy` and atomically swap it in place.
/// Intended for daemon RPC jobs (does not restart the daemon mid-RPC).
pub async fn perform_self_update(log: &JobLogWriter) -> Result<String> {
    log.section(&format!(
        "Checking GitHub Releases (current v{})",
        env!("CARGO_PKG_VERSION")
    ));
    let outcome = perform_self_update_inner(false, |line| log.line(line)).await?;
    Ok(outcome.message)
}

/// Standalone CLI self-update (no running daemon required).
/// Atomically replaces the current executable, ensures the `berth` symlink exists alongside
/// `berth-deploy`, and restarts `berth-deploy-tools.service` if active and running as root.
pub async fn perform_self_update_standalone<F>(on_log: F) -> Result<SelfUpdateOutcome>
where
    F: FnMut(&str),
{
    perform_self_update_inner(true, on_log).await
}

async fn perform_self_update_inner<F>(
    allow_daemon_restart: bool,
    mut on_log: F,
) -> Result<SelfUpdateOutcome>
where
    F: FnMut(&str),
{
    let current_ver = env!("CARGO_PKG_VERSION");
    let arch = std::env::consts::ARCH;
    let expected_asset = match arch {
        "x86_64" => "berth-deploy-linux-x86_64",
        "aarch64" => "berth-deploy-linux-aarch64",
        other => bail!("unsupported architecture '{}' for self-update", other),
    };

    on_log(&format!(
        "Checking GitHub Releases (current v{}, arch {})...",
        current_ver, arch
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
        on_log(&msg);
        return Ok(SelfUpdateOutcome {
            updated: false,
            from_version: current_ver.to_string(),
            to_version: latest_ver.to_string(),
            daemon_restarted: false,
            message: msg,
        });
    }

    if let (Some(cur), Some(lat)) = (parse_semver(current_ver), parse_semver(latest_ver)) {
        if lat < cur {
            let msg = format!(
                "Current version v{} is newer than latest release {} — skipping",
                current_ver, rel.tag_name
            );
            on_log(&msg);
            return Ok(SelfUpdateOutcome {
                updated: false,
                from_version: current_ver.to_string(),
                to_version: latest_ver.to_string(),
                daemon_restarted: false,
                message: msg,
            });
        }
    }

    let Some(asset) = rel.assets.iter().find(|a| a.name == expected_asset) else {
        bail!(
            "release {} does not contain asset '{}'",
            rel.tag_name,
            expected_asset
        );
    };

    let current_exe =
        std::env::current_exe().context("cannot determine current executable path")?;
    let parent = current_exe
        .parent()
        .unwrap_or_else(|| Path::new("/usr/local/bin"));

    // Fail fast with an actionable sudo hint before downloading if the install dir is not writable.
    ensure_dir_writable(parent)?;

    on_log(&format!(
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

    let tmp_path = parent.join(format!(".berth-deploy.new.{}", std::process::id()));

    if let Err(err) = write_and_swap(&tmp_path, &current_exe, &bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Ensure the `berth` command symlink exists alongside `berth-deploy`.
    ensure_berth_symlink(&current_exe, &mut on_log);

    let daemon_active = is_systemd_service_active();
    let mut daemon_restarted = false;
    let msg = if daemon_active {
        if allow_daemon_restart && is_effective_root() {
            match Command::new("systemctl")
                .args(["restart", SERVICE_NAME])
                .status()
            {
                Ok(st) if st.success() => {
                    daemon_restarted = true;
                    format!(
                        "Updated berth v{} -> {} and restarted {}",
                        current_ver, rel.tag_name, SERVICE_NAME
                    )
                }
                _ => format!(
                    "Updated berth v{} -> {}. Restart daemon: sudo systemctl restart berth-deploy-tools",
                    current_ver, rel.tag_name
                ),
            }
        } else {
            format!(
                "Updated berth v{} -> {}. Restart daemon: sudo systemctl restart berth-deploy-tools",
                current_ver, rel.tag_name
            )
        }
    } else {
        format!("Updated berth v{} -> {}", current_ver, rel.tag_name)
    };

    on_log(&msg);
    Ok(SelfUpdateOutcome {
        updated: true,
        from_version: current_ver.to_string(),
        to_version: latest_ver.to_string(),
        daemon_restarted,
        message: msg,
    })
}

fn write_and_swap(tmp_path: &Path, target_exe: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(tmp_path, bytes).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            anyhow::anyhow!(
                "permission denied writing to {} — re-run with sudo (e.g. `sudo berth --update`)",
                tmp_path.display()
            )
        } else {
            anyhow::Error::new(e).context(format!(
                "failed to write new binary to {}",
                tmp_path.display()
            ))
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(tmp_path, target_exe).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            anyhow::anyhow!(
                "permission denied replacing {} — re-run with sudo (e.g. `sudo berth --update`)",
                target_exe.display()
            )
        } else {
            anyhow::Error::new(e).context(format!("failed to replace {}", target_exe.display()))
        }
    })?;
    Ok(())
}

fn ensure_dir_writable(dir: &Path) -> Result<()> {
    let probe = dir.join(format!(".berth-write-check.{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            bail!(
                "permission denied updating binary in {} — re-run with sudo (e.g. `sudo berth --update`)",
                dir.display()
            );
        }
        Err(e) => {
            Err(e).with_context(|| format!("cannot write to install directory {}", dir.display()))
        }
    }
}

fn ensure_berth_symlink(exe_path: &Path, on_log: &mut impl FnMut(&str)) {
    #[cfg(unix)]
    {
        let Some(file_name) = exe_path.file_name().and_then(|s| s.to_str()) else {
            return;
        };
        let Some(parent) = exe_path.parent() else {
            return;
        };
        if file_name == "berth-deploy" {
            let symlink_path = parent.join("berth");
            if std::fs::symlink_metadata(&symlink_path).is_err() {
                if let Err(err) = std::os::unix::fs::symlink(exe_path, &symlink_path) {
                    on_log(&format!(
                        "Note: could not create symlink {} -> {}: {}",
                        symlink_path.display(),
                        exe_path.display(),
                        err
                    ));
                } else {
                    on_log(&format!(
                        "Registered command symlink {} -> {}",
                        symlink_path.display(),
                        exe_path.display()
                    ));
                }
            }
        }
    }
}

fn is_systemd_service_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", SERVICE_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Returns true when the current process has effective UID 0 (root) on Linux.
pub fn is_effective_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next();
            if let Some(effective) = parts.next() {
                return effective == "0";
            }
        }
    }
    false
}

/// Parse a strict `X.Y.Z` semantic version (with optional leading `v`).
/// Returns `None` for pre-release or non-numeric versions so string comparison governs those.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_semver() {
        assert_eq!(parse_semver("0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("v1.12.3"), Some((1, 12, 3)));
        assert_eq!(parse_semver("0.2.0-rc.1"), None);
        assert_eq!(parse_semver("0.2"), None);
        assert_eq!(parse_semver("not-a-ver"), None);
    }

    #[test]
    fn test_ensure_berth_symlink_creates_alias() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("berth-deploy");
        std::fs::write(&exe, b"bin").unwrap();

        let mut logs = Vec::new();
        ensure_berth_symlink(&exe, &mut |l| logs.push(l.to_string()));

        let link = dir.path().join("berth");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), exe);
        assert!(!logs.is_empty());

        // Second call is a no-op.
        logs.clear();
        ensure_berth_symlink(&exe, &mut |l| logs.push(l.to_string()));
        assert!(logs.is_empty());
    }
}
