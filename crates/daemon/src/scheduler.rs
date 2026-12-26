use std::time::Duration;

use berth_core::manifest::{BackupScheduleConfig, InheritOrOff, InheritOrOffKeyword, Manifest};
use berth_core::server_config::ServerConfig;
use chrono::{DateTime, Utc};
use croner::Cron;
use tracing::{info, warn};

use crate::certs::installed_cert_days_remaining;
use crate::compose::load_project_env;
use crate::monitor::{
    disk_used_percent, emit_stateful_alert, resolve_notifications, run_health_checks,
};
use crate::radar::resolve_radar_config;
use crate::server::DaemonState;

pub fn resolve_schedule<'a>(
    manifest: &'a Manifest,
    server: &'a ServerConfig,
) -> Option<&'a BackupScheduleConfig> {
    match &manifest.backups.schedule {
        InheritOrOff::Keyword(InheritOrOffKeyword::Off) => None,
        InheritOrOff::Keyword(InheritOrOffKeyword::Inherit) => Some(&server.defaults.schedule),
        InheritOrOff::Config(c) => Some(c),
    }
}

fn cron_due(expr: &str, last_run: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    let Ok(cron) = Cron::new(expr).parse() else {
        return false;
    };
    let anchor = last_run.unwrap_or_else(|| now - chrono::Duration::minutes(2));
    match cron.find_next_occurrence(&anchor, false) {
        Ok(next) => next <= now,
        Err(_) => false,
    }
}

/// Spawn the daemon's internal cron & hourly health/disk/cert/backup monitor loop.
pub fn spawn_background_loops(state: DaemonState) {
    // 1. Internal cron scheduler (ticks every 60s)
    let sched_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        // Skip immediate tick on startup so startup isn't flooded with backups
        interval.tick().await;
        loop {
            interval.tick().await;
            run_schedule_tick(&sched_state).await;
        }
    });

    // 2. Hourly health, disk, certificate, and backup-age monitor
    let mon_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            run_hourly_checks(&mon_state).await;
        }
    });
}

async fn run_schedule_tick(state: &DaemonState) {
    let Ok(projects) = state.db.list_projects() else {
        return;
    };
    let now = Utc::now();

    for proj in projects {
        let repo_path = std::path::PathBuf::from(&proj.repo_path);
        let Ok((manifest, _)) = berth_core::validate_repository(&repo_path) else {
            continue;
        };

        // Periodic Radar CVE scan
        if let Some(radar_cfg) = resolve_radar_config(&manifest, &state.config) {
            let last = state
                .db
                .get_last_schedule_run(&proj.name, "radar")
                .ok()
                .flatten();
            if cron_due(&radar_cfg.schedule, last, now) {
                let _ = state.db.set_last_schedule_run(&proj.name, "radar", now);
                info!("Scheduled Radar CVE scan for '{}'", proj.name);
                if let Err(e) = state.start_radar_scan_job(proj.name.clone(), true).await {
                    warn!(
                        "Scheduled Radar scan failed to start for '{}': {}",
                        proj.name, e
                    );
                }
            }
        }

        let Some(sched) = resolve_schedule(&manifest, &state.config) else {
            continue;
        };

        // DB backup
        if !manifest.storage.postgres.is_off() {
            let last = state
                .db
                .get_last_schedule_run(&proj.name, "db_backup")
                .ok()
                .flatten();
            if cron_due(&sched.db_cron, last, now) {
                let _ = state.db.set_last_schedule_run(&proj.name, "db_backup", now);
                info!("Scheduled DB backup for '{}'", proj.name);
                if let Err(e) = state.start_backup_job(proj.name.clone(), false, true).await {
                    warn!(
                        "Scheduled DB backup failed to start for '{}': {}",
                        proj.name, e
                    );
                }
            }
        }

        // Volume backup
        if !manifest.storage.volumes.is_empty() || !manifest.storage.commands.is_empty() {
            let last = state
                .db
                .get_last_schedule_run(&proj.name, "volume_backup")
                .ok()
                .flatten();
            if cron_due(&sched.volume_cron, last, now) {
                let _ = state
                    .db
                    .set_last_schedule_run(&proj.name, "volume_backup", now);
                info!("Scheduled volume backup for '{}'", proj.name);
                if let Err(e) = state.start_backup_job(proj.name.clone(), true, true).await {
                    warn!(
                        "Scheduled volume backup failed to start for '{}': {}",
                        proj.name, e
                    );
                }
            }
        }

        // Sunday backup verify
        if !manifest.storage.postgres.is_off() {
            let last = state
                .db
                .get_last_schedule_run(&proj.name, "verify")
                .ok()
                .flatten();
            if cron_due(&sched.verify_cron, last, now) {
                let _ = state.db.set_last_schedule_run(&proj.name, "verify", now);
                info!("Scheduled backup verification for '{}'", proj.name);
                if let Err(e) = state.start_verify_job(proj.name.clone(), None).await {
                    warn!(
                        "Scheduled verify failed to start for '{}': {}",
                        proj.name, e
                    );
                }
            }
        }
    }
}

async fn run_hourly_checks(state: &DaemonState) {
    // Server-wide disk usage check
    if let Some(used) = disk_used_percent(&state.config.data_dir).await {
        let ok = used < state.config.defaults.disk_warn_percent;
        emit_stateful_alert(
            &state.db,
            state.config.defaults.notifications.as_ref(),
            "server:disk",
            "server",
            ok,
            &format!(
                "Disk usage is {}% (threshold {}%)",
                used, state.config.defaults.disk_warn_percent
            ),
        )
        .await;
    }

    let Ok(projects) = state.db.list_projects() else {
        return;
    };

    for proj in projects {
        let repo_path = std::path::PathBuf::from(&proj.repo_path);
        let Ok((manifest, _)) = berth_core::validate_repository(&repo_path) else {
            continue;
        };
        let notif = resolve_notifications(&manifest, &state.config);
        let env = load_project_env(&repo_path);

        // 1. Health checks
        let checks = run_health_checks(&manifest, &env).await;
        for hc in checks {
            let key = format!("health:{}:{}", proj.name, hc.name);
            let detail = if hc.ok {
                format!("{} ({}) is healthy", hc.name, hc.url)
            } else {
                format!(
                    "{} ({}) failed: {}",
                    hc.name,
                    hc.url,
                    hc.error.as_deref().unwrap_or("unhealthy")
                )
            };
            emit_stateful_alert(&state.db, notif, &key, &proj.name, hc.ok, &detail).await;
        }

        // 2. Installed certificate expiry check
        if let Some(days) = installed_cert_days_remaining(&state.config.caddy_dir(), &proj.name) {
            let ok = days > state.config.defaults.cert_warn_days as i64;
            emit_stateful_alert(
                &state.db,
                notif,
                &format!("cert:{}", proj.name),
                &proj.name,
                ok,
                &format!("TLS certificate expires in {} day(s)", days),
            )
            .await;
        }

        // 3. Backup staleness check
        if !manifest.storage.postgres.is_off() {
            let max_hours = state.config.defaults.backup_max_age_hours as i64;
            let (ok, detail) = match proj.last_backup_at {
                Some(ts) => {
                    let age_h = (Utc::now() - ts).num_hours();
                    (
                        age_h <= max_hours,
                        format!("Newest backup is {}h old (max {}h)", age_h, max_hours),
                    )
                }
                None => (false, "No database backup recorded yet".into()),
            };
            emit_stateful_alert(
                &state.db,
                notif,
                &format!("backup_age:{}", proj.name),
                &proj.name,
                ok,
                &detail,
            )
            .await;
        }
    }
}
