use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use berth_core::jsonc::parse_jsonc;
use berth_core::rpc::{RpcRequest, RpcResponse};
use berth_core::server_config::ServerConfig;
use berth_daemon::client::DaemonClient;
use berth_daemon::self_update::is_effective_root;
use serde::Serialize;

const DEFAULT_SERVER_CONFIG: &str = "/etc/berth-deploy-tools/server.jsonc";
const SYSTEMD_SERVICE_NAME: &str = "berth-deploy-tools.service";
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/berth-deploy-tools.service";
const COMPANION_NAMES: &[&str] = &["berth", "berth-deploy", "bdt"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckLevel {
    Ok,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub level: CheckLevel,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub executable: String,
    pub checks: Vec<DoctorCheck>,
}

pub async fn run_doctor(
    config_arg: Option<&Path>,
    socket_arg: Option<&Path>,
    json: bool,
) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION").to_string();
    let current_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("<unknown>"));
    let mut checks = Vec::new();

    checks.push(DoctorCheck {
        name: "cli".into(),
        level: CheckLevel::Ok,
        detail: format!("berth v{} ({})", version, current_exe.display()),
    });

    // Check PATH registrations for `berth`, `berth-deploy`, and legacy `bdt`.
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let canonical_exe = std::fs::canonicalize(&current_exe).ok();

    match find_in_path("berth", &path_var) {
        Some(found) => {
            let resolved = std::fs::canonicalize(&found).ok();
            if canonical_exe.is_some() && resolved == canonical_exe {
                checks.push(DoctorCheck {
                    name: "command:berth".into(),
                    level: CheckLevel::Ok,
                    detail: format_cmd_path(&found),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "command:berth".into(),
                    level: CheckLevel::Warn,
                    detail: format!(
                        "{} (points to a different binary than {})",
                        format_cmd_path(&found),
                        current_exe.display()
                    ),
                });
            }
        }
        None => {
            checks.push(DoctorCheck {
                name: "command:berth".into(),
                level: CheckLevel::Info,
                detail: "not found on PATH (run deploy/ubuntu/install.sh on Ubuntu servers)".into(),
            });
        }
    }

    if let Some(found) = find_in_path("berth-deploy", &path_var) {
        checks.push(DoctorCheck {
            name: "command:berth-deploy".into(),
            level: CheckLevel::Ok,
            detail: format_cmd_path(&found),
        });
    }

    if let Some(found) = find_in_path("bdt", &path_var) {
        if is_symlink_to(&found, &current_exe) {
            checks.push(DoctorCheck {
                name: "command:bdt".into(),
                level: CheckLevel::Warn,
                detail: format!(
                    "legacy symlink {} found; safe to remove in favor of `berth`",
                    found.display()
                ),
            });
        }
    }

    // Check server.jsonc config.
    let cfg_path = config_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SERVER_CONFIG));
    let mut parsed_cfg = ServerConfig::default();
    if cfg_path.is_file() {
        match std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read {}", cfg_path.display()))
            .and_then(|raw| parse_jsonc::<ServerConfig>(&raw))
        {
            Ok(cfg) => {
                checks.push(DoctorCheck {
                    name: "config".into(),
                    level: CheckLevel::Ok,
                    detail: format!("{} (valid JSONC)", cfg_path.display()),
                });
                parsed_cfg = cfg;
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "config".into(),
                    level: CheckLevel::Fail,
                    detail: format!("{}: {:#}", cfg_path.display(), err),
                });
            }
        }
    } else if config_arg.is_some() {
        checks.push(DoctorCheck {
            name: "config".into(),
            level: CheckLevel::Fail,
            detail: format!("explicit config file not found: {}", cfg_path.display()),
        });
    } else {
        checks.push(DoctorCheck {
            name: "config".into(),
            level: CheckLevel::Info,
            detail: format!("{} not present (using defaults)", cfg_path.display()),
        });
    }

    // Check systemd service status if systemctl is available.
    if find_in_path("systemctl", &path_var).is_some() {
        let unit_exists = Path::new(SYSTEMD_UNIT_PATH).is_file();
        if unit_exists {
            let active = cmd_first_line("systemctl", &["is-active", SYSTEMD_SERVICE_NAME])
                .unwrap_or_else(|| "inactive".into());
            let enabled = cmd_first_line("systemctl", &["is-enabled", SYSTEMD_SERVICE_NAME])
                .unwrap_or_else(|| "disabled".into());
            let level = if active == "active" {
                CheckLevel::Ok
            } else {
                CheckLevel::Warn
            };
            checks.push(DoctorCheck {
                name: "systemd".into(),
                level,
                detail: format!("{} ({}, {})", SYSTEMD_SERVICE_NAME, active, enabled),
            });
        } else {
            checks.push(DoctorCheck {
                name: "systemd".into(),
                level: CheckLevel::Info,
                detail: format!("{} not installed", SYSTEMD_SERVICE_NAME),
            });
        }
    }

    // Check daemon Unix socket connectivity.
    let sock_path = socket_arg
        .map(PathBuf::from)
        .unwrap_or_else(|| parsed_cfg.socket_path.clone());
    if sock_path.exists() {
        match DaemonClient::connect(&sock_path).await {
            Ok(mut client) => match client.call(RpcRequest::ServerStatus).await {
                Ok(RpcResponse::ServerStatus(st)) => {
                    checks.push(DoctorCheck {
                        name: "daemon".into(),
                        level: CheckLevel::Ok,
                        detail: format!(
                            "connected at {} (v{}, projects={}, edge_caddy={})",
                            sock_path.display(),
                            st.version,
                            st.project_count,
                            if st.edge_caddy_running { "UP" } else { "IDLE" }
                        ),
                    });
                    if st.version != version {
                        checks.push(DoctorCheck {
                            name: "daemon:version".into(),
                            level: CheckLevel::Warn,
                            detail: format!(
                                "daemon v{} differs from CLI v{} — run: sudo systemctl restart berth-deploy-tools",
                                st.version, version
                            ),
                        });
                    }
                }
                Ok(_) => {
                    checks.push(DoctorCheck {
                        name: "daemon".into(),
                        level: CheckLevel::Warn,
                        detail: format!("unexpected RPC response from {}", sock_path.display()),
                    });
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: "daemon".into(),
                        level: CheckLevel::Fail,
                        detail: format!("RPC error on {}: {}", sock_path.display(), err),
                    });
                }
            },
            Err(err) => {
                let err_str = format!("{:#}", err);
                if err_str.to_lowercase().contains("permission denied") {
                    checks.push(DoctorCheck {
                        name: "daemon".into(),
                        level: CheckLevel::Fail,
                        detail: format!(
                            "permission denied connecting to {} — add your user to group 'berth' (`sudo usermod -aG berth $USER && newgrp berth`)",
                            sock_path.display()
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "daemon".into(),
                        level: CheckLevel::Warn,
                        detail: format!(
                            "socket {} exists but connection failed ({})",
                            sock_path.display(),
                            err
                        ),
                    });
                }
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "daemon".into(),
            level: CheckLevel::Info,
            detail: format!("not running (socket {} not found)", sock_path.display()),
        });
    }

    // Check external tool dependencies.
    match cmd_first_line("docker", &["--version"]) {
        Some(ver) => {
            let compose = cmd_first_line("docker", &["compose", "version"])
                .unwrap_or_else(|| "compose plugin missing".into());
            checks.push(DoctorCheck {
                name: "docker".into(),
                level: CheckLevel::Ok,
                detail: format!("{} | {}", ver, compose),
            });
        }
        None => {
            checks.push(DoctorCheck {
                name: "docker".into(),
                level: CheckLevel::Warn,
                detail: "docker not found on PATH".into(),
            });
        }
    }

    match cmd_first_line("git", &["--version"]) {
        Some(ver) => checks.push(DoctorCheck {
            name: "git".into(),
            level: CheckLevel::Ok,
            detail: ver,
        }),
        None => checks.push(DoctorCheck {
            name: "git".into(),
            level: CheckLevel::Warn,
            detail: "git not found on PATH".into(),
        }),
    }

    let trivy_bin = parsed_cfg.trivy_bin.as_str();
    match cmd_first_line(trivy_bin, &["--version"]) {
        Some(ver) => checks.push(DoctorCheck {
            name: "trivy".into(),
            level: CheckLevel::Ok,
            detail: format!("{} ({})", trivy_bin, ver),
        }),
        None => checks.push(DoctorCheck {
            name: "trivy".into(),
            level: CheckLevel::Info,
            detail: format!(
                "{} not found on PATH (optional; required for Radar CVE scans)",
                trivy_bin
            ),
        }),
    }

    let report = DoctorReport {
        version,
        executable: current_exe.display().to_string(),
        checks,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("berth doctor (v{})", report.version);
        for check in &report.checks {
            let tag = match check.level {
                CheckLevel::Ok => "OK  ",
                CheckLevel::Info => "INFO",
                CheckLevel::Warn => "WARN",
                CheckLevel::Fail => "FAIL",
            };
            println!("  [{}] {:<20} {}", tag, check.name, check.detail);
        }
    }

    let failures = report
        .checks
        .iter()
        .filter(|c| c.level == CheckLevel::Fail)
        .count();
    if failures > 0 {
        bail!("doctor reported {} failing check(s)", failures);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct UninstallPlan {
    pub executable: PathBuf,
    pub symlinks: Vec<PathBuf>,
    pub remove_systemd_unit: bool,
    pub systemd_unit_path: PathBuf,
}

pub fn run_uninstall(yes: bool) -> Result<()> {
    let current_exe =
        std::env::current_exe().context("cannot determine current executable path")?;
    if is_cargo_build_artifact(&current_exe) {
        bail!(
            "refusing to uninstall development build binary at {} — run the installed `berth` binary instead",
            current_exe.display()
        );
    }

    let unit_path = PathBuf::from(SYSTEMD_UNIT_PATH);
    let plan = build_uninstall_plan(&current_exe, &unit_path);

    // Check write permissions before prompting/removing so the user gets an immediate sudo hint.
    let parent = plan
        .executable
        .parent()
        .unwrap_or_else(|| Path::new("/usr/local/bin"));
    check_uninstall_permissions(parent, plan.remove_systemd_unit)?;

    println!("The following berth installation files will be removed:");
    println!("  - binary:  {}", plan.executable.display());
    for link in &plan.symlinks {
        println!("  - symlink: {}", link.display());
    }
    if plan.remove_systemd_unit {
        println!(
            "  - service: {} (will stop, disable, and remove {})",
            SYSTEMD_SERVICE_NAME,
            plan.systemd_unit_path.display()
        );
    }
    println!();
    println!(
        "Preserved (not deleted): /etc/berth-deploy-tools, /var/lib/berth-deploy-tools, /srv/berth, and Docker containers/volumes."
    );

    if !yes {
        print!("Proceed with uninstall? [y/N]: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized != "y" && normalized != "yes" {
            println!("Uninstall cancelled.");
            return Ok(());
        }
    }

    execute_uninstall(&plan)?;

    println!("berth has been uninstalled.");
    if plan.remove_systemd_unit {
        println!("To also remove config/state/user manually if no longer needed:");
        println!("  sudo rm -rf /etc/berth-deploy-tools /var/lib/berth-deploy-tools");
        println!("  sudo userdel berth && sudo groupdel berth");
    }
    Ok(())
}

fn build_uninstall_plan(exe_path: &Path, systemd_unit_path: &Path) -> UninstallPlan {
    let symlinks = find_companion_symlinks(exe_path);
    let remove_systemd_unit = systemd_unit_references_exe(systemd_unit_path, exe_path);
    UninstallPlan {
        executable: exe_path.to_path_buf(),
        symlinks,
        remove_systemd_unit,
        systemd_unit_path: systemd_unit_path.to_path_buf(),
    }
}

fn execute_uninstall(plan: &UninstallPlan) -> Result<()> {
    if plan.remove_systemd_unit {
        let _ = Command::new("systemctl")
            .args(["disable", "--now", SYSTEMD_SERVICE_NAME])
            .status();
        if plan.systemd_unit_path.exists() {
            std::fs::remove_file(&plan.systemd_unit_path).with_context(|| {
                format!(
                    "failed to remove systemd unit {}",
                    plan.systemd_unit_path.display()
                )
            })?;
        }
        let _ = Command::new("systemctl").args(["daemon-reload"]).status();
    }

    for link in &plan.symlinks {
        if std::fs::symlink_metadata(link).is_ok() {
            std::fs::remove_file(link)
                .with_context(|| format!("failed to remove symlink {}", link.display()))?;
        }
    }

    if plan.executable.exists() {
        std::fs::remove_file(&plan.executable)
            .with_context(|| format!("failed to remove binary {}", plan.executable.display()))?;
    }

    Ok(())
}

fn check_uninstall_permissions(bin_dir: &Path, needs_systemd_write: bool) -> Result<()> {
    if needs_systemd_write && !is_effective_root() {
        bail!(
            "permission denied: removing {} requires root — re-run with sudo (e.g. `sudo berth --uninstall`)",
            SYSTEMD_UNIT_PATH
        );
    }
    let probe = bin_dir.join(format!(".berth-uninstall-check.{}", std::process::id()));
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
                "permission denied removing files in {} — re-run with sudo (e.g. `sudo berth --uninstall`)",
                bin_dir.display()
            );
        }
        Err(e) => Err(e).with_context(|| format!("cannot write to {}", bin_dir.display())),
    }
}

fn is_cargo_build_artifact(path: &Path) -> bool {
    let components: Vec<&str> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    components
        .windows(2)
        .any(|w| w[0] == "target" && matches!(w[1], "debug" | "release" | "deps"))
}

fn find_companion_symlinks(exe_path: &Path) -> Vec<PathBuf> {
    let Some(parent) = exe_path.parent() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for name in COMPANION_NAMES {
        let candidate = parent.join(name);
        if candidate == exe_path {
            continue;
        }
        if is_symlink_to(&candidate, exe_path) {
            found.push(candidate);
        }
    }
    found
}

fn is_symlink_to(candidate: &Path, target_exe: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(candidate) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    if let (Ok(c_canon), Ok(t_canon)) = (
        std::fs::canonicalize(candidate),
        std::fs::canonicalize(target_exe),
    ) {
        return c_canon == t_canon;
    }
    if let Ok(raw_link) = std::fs::read_link(candidate) {
        let resolved = if raw_link.is_absolute() {
            raw_link
        } else if let Some(parent) = candidate.parent() {
            parent.join(raw_link)
        } else {
            raw_link
        };
        return resolved == target_exe;
    }
    false
}

fn systemd_unit_references_exe(unit_path: &Path, exe_path: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(unit_path) else {
        return false;
    };
    let exe_str = exe_path.to_string_lossy();
    content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("ExecStart=") && trimmed.contains(exe_str.as_ref())
    })
}

fn find_in_path(name: &str, path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn format_cmd_path(path: &Path) -> String {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(path) {
                return format!("{} -> {}", path.display(), target.display());
            }
        }
    }
    path.display().to_string()
}

fn cmd_first_line(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().map(str::trim).unwrap_or("");
    if !line.is_empty() {
        return Some(line.to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let err_line = stderr.lines().next().map(str::trim).unwrap_or("");
    if !err_line.is_empty() && output.status.success() {
        Some(err_line.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_cargo_build_artifact() {
        assert!(is_cargo_build_artifact(Path::new(
            "/home/sina/projects/berth-deploy-tools/target/debug/berth-deploy"
        )));
        assert!(is_cargo_build_artifact(Path::new(
            "/repo/target/release/berth-deploy"
        )));
        assert!(!is_cargo_build_artifact(Path::new(
            "/usr/local/bin/berth-deploy"
        )));
        assert!(!is_cargo_build_artifact(Path::new(
            "/home/sina/.local/bin/berth-deploy"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn test_find_companion_symlinks_and_execute_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("berth-deploy");
        let other = dir.path().join("other-tool");
        std::fs::write(&exe, b"binary").unwrap();
        std::fs::write(&other, b"other").unwrap();

        let berth_link = dir.path().join("berth");
        std::os::unix::fs::symlink(&exe, &berth_link).unwrap();

        // `bdt` points to an unrelated binary -> must NOT be removed!
        let bdt_link = dir.path().join("bdt");
        std::os::unix::fs::symlink(&other, &bdt_link).unwrap();

        let found = find_companion_symlinks(&exe);
        assert_eq!(found, vec![berth_link.clone()]);

        let missing_unit = dir.path().join("no-unit.service");
        let plan = build_uninstall_plan(&exe, &missing_unit);
        assert!(!plan.remove_systemd_unit);

        execute_uninstall(&plan).unwrap();
        assert!(!exe.exists());
        assert!(std::fs::symlink_metadata(&berth_link).is_err());
        // Unrelated symlink and binary remain untouched.
        assert!(std::fs::symlink_metadata(&bdt_link).is_ok());
        assert!(other.exists());
    }

    #[test]
    fn test_systemd_unit_references_exe() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("berth-deploy-tools.service");
        std::fs::write(
            &unit,
            "[Service]\nExecStart=/usr/local/bin/berth-deploy --config /etc/berth-deploy-tools/server.jsonc daemon\n",
        )
        .unwrap();

        assert!(systemd_unit_references_exe(
            &unit,
            Path::new("/usr/local/bin/berth-deploy")
        ));
        assert!(!systemd_unit_references_exe(
            &unit,
            Path::new("/home/sina/.local/bin/berth-deploy")
        ));
    }
}
