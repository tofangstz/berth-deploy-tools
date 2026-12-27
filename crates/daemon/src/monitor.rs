use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use berth_core::caddy_template::interpolate_env_placeholders;
use berth_core::manifest::{
    IngressConfig, InheritOrOff, InheritOrOffKeyword, Manifest, NotificationConfig,
};
use berth_core::rpc::HealthCheckResult;
use berth_core::server_config::ServerConfig;
use chrono::Utc;
use futures_util::future::join_all;
use tokio::process::Command;

use crate::db::StateDb;

pub fn resolve_notifications<'a>(
    manifest: &'a Manifest,
    server: &'a ServerConfig,
) -> Option<&'a NotificationConfig> {
    match &manifest.notifications {
        InheritOrOff::Keyword(InheritOrOffKeyword::Off) => None,
        InheritOrOff::Keyword(InheritOrOffKeyword::Inherit) => {
            server.defaults.notifications.as_ref()
        }
        InheritOrOff::Config(c) => Some(c),
    }
}

/// Probe all HTTP(S) health checks declared in `manifest.ingress.healthChecks` concurrently.
pub async fn run_health_checks(
    manifest: &Manifest,
    env: &BTreeMap<String, String>,
) -> Vec<HealthCheckResult> {
    let IngressConfig::Caddy { health_checks, .. } = &manifest.ingress else {
        return Vec::new();
    };
    if health_checks.is_empty() {
        return Vec::new();
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return Vec::new();
    };

    let futs = health_checks.iter().map(|hc| {
        let client = client.clone();
        async move {
            let url = match interpolate_env_placeholders(&hc.url, env) {
                Ok(u) => u,
                Err(e) => {
                    return HealthCheckResult {
                        name: hc.name.clone(),
                        url: hc.url.clone(),
                        ok: false,
                        status_code: None,
                        error: Some(e.to_string()),
                    };
                }
            };
            match client.get(&url).send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    let ok = code == hc.expected_status;
                    HealthCheckResult {
                        name: hc.name.clone(),
                        url,
                        ok,
                        status_code: Some(code),
                        error: if ok {
                            None
                        } else {
                            Some(format!(
                                "expected HTTP {}, got {}",
                                hc.expected_status, code
                            ))
                        },
                    }
                }
                Err(e) => HealthCheckResult {
                    name: hc.name.clone(),
                    url,
                    ok: false,
                    status_code: None,
                    error: Some(e.to_string()),
                },
            }
        }
    });

    join_all(futs).await
}

/// Read root/data filesystem usage percentage via `df -P`.
pub async fn disk_used_percent(path: &Path) -> Option<u8> {
    let target = if path.exists() { path } else { Path::new("/") };
    let out = Command::new("df")
        .arg("-P")
        .arg(target)
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    let pct_col = cols.get(4)?;
    pct_col.trim_end_matches('%').parse::<u8>().ok()
}

/// Send an alert (webhook JSON POST or Telegram Bot API `sendMessage`).
pub async fn send_notification(
    cfg: &NotificationConfig,
    project: &str,
    severity: &str,
    text: &str,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    if let Some(chat_id) = &cfg.chat_id {
        let payload = serde_json::json!({
            "chat_id": chat_id,
            "text": format!("[berth-deploy | {} | {}]\n{}", project, severity.to_uppercase(), text),
        });
        let _ = client.post(&cfg.url).json(&payload).send().await?;
    } else {
        let payload = serde_json::json!({
            "project": project,
            "severity": severity,
            "text": format!("[berth-deploy | {} | {}] {}", project, severity.to_uppercase(), text),
            "timestamp": Utc::now().to_rfc3339(),
        });
        let _ = client.post(&cfg.url).json(&payload).send().await?;
    }
    Ok(())
}

/// Stateful transition-based alert dispatcher: alerts on failure transitions, re-notifies after 12h if still failing,
/// and sends a single recovery message when status returns to `"ok"`.
pub async fn emit_stateful_alert(
    db: &StateDb,
    cfg: Option<&NotificationConfig>,
    alert_key: &str,
    project: &str,
    ok: bool,
    detail: &str,
) {
    let prev = db.get_alert_state(alert_key).ok().flatten();
    let new_status = if ok { "ok" } else { "fail" };

    match prev {
        None if ok => {
            let _ = db.set_alert_state(alert_key, "ok");
        }
        Some((ref s, _)) if s == "ok" && ok => {}
        Some((ref s, ts)) if s == "fail" && !ok => {
            if (Utc::now() - ts).num_hours() >= 12 {
                if let Some(c) = cfg {
                    let _ = send_notification(c, project, "warning", detail).await;
                }
                let _ = db.set_alert_state(alert_key, "fail");
            }
        }
        Some((ref s, _)) if s == "fail" && ok => {
            if let Some(c) = cfg {
                let _ =
                    send_notification(c, project, "recovered", &format!("Recovered: {}", detail))
                        .await;
            }
            let _ = db.set_alert_state(alert_key, "ok");
        }
        _ => {
            if let Some(c) = cfg {
                let _ = send_notification(c, project, "error", detail).await;
            }
            let _ = db.set_alert_state(alert_key, new_status);
        }
    }
}
