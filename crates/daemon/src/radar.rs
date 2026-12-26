use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use berth_core::jsonc::parse_jsonc;
use berth_core::manifest::{InheritOrOff, InheritOrOffKeyword, Manifest};
use berth_core::radar::{
    RadarAdvisory, RadarConfig, RadarIgnoreEntry, RadarIgnoreFile, RadarReport, RadarThresholds,
    RadarWebhookAdvisory, RadarWebhookConfig, RadarWebhookPayload,
};
use berth_core::server_config::ServerConfig;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::compose::{compose_cmd, load_project_env};
use crate::db::RadarSeenRow;
use crate::logs::JobLogWriter;
use crate::monitor::{resolve_notifications, send_notification};
use crate::server::DaemonState;

const KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_API_URL: &str = "https://api.first.org/data/v1/epss";
const KEV_CACHE_TTL_SECS: u64 = 24 * 3600;

/// Resolve effective Radar configuration for a project (`"off"` -> `None`, `"inherit"` -> `server.defaults.radar`).
pub fn resolve_radar_config(manifest: &Manifest, server: &ServerConfig) -> Option<RadarConfig> {
    match &manifest.radar {
        InheritOrOff::Keyword(InheritOrOffKeyword::Off) => None,
        InheritOrOff::Keyword(InheritOrOffKeyword::Inherit) => server.defaults.radar.clone(),
        InheritOrOff::Config(c) => Some(c.clone()),
    }
}

type GraceEntry = (DateTime<Utc>, oneshot::Sender<()>);

/// Cancelable Tokio countdown registry for opt-in automatic KEV Caddy 503 maintenance mode.
#[derive(Clone, Default)]
pub struct MaintenanceGraceRegistry {
    pending: Arc<Mutex<HashMap<String, GraceEntry>>>,
}

impl MaintenanceGraceRegistry {
    pub fn grace_until(&self, project: &str) -> Option<DateTime<Utc>> {
        let guard = self.pending.lock().unwrap();
        let (until, _) = guard.get(project)?;
        if *until > Utc::now() {
            Some(*until)
        } else {
            None
        }
    }

    pub fn cancel(&self, project: &str) -> bool {
        let removed = self.pending.lock().unwrap().remove(project);
        if let Some((_, tx)) = removed {
            let _ = tx.send(());
            true
        } else {
            false
        }
    }

    /// Start a cancelable countdown before flipping Caddy to 503 maintenance mode.
    /// Returns `(deadline, newly_scheduled)`. If a countdown is already ticking for `project`,
    /// preserves the existing deadline and returns `(existing, false)`.
    pub fn schedule(
        &self,
        state: DaemonState,
        project: String,
        minutes: u32,
        reason: String,
    ) -> (DateTime<Utc>, bool) {
        let mins = minutes.clamp(1, 1440);
        let mut guard = self.pending.lock().unwrap();
        if let Some((existing_until, _)) = guard.get(&project) {
            if *existing_until > Utc::now() {
                return (*existing_until, false);
            }
        }

        let deadline = Utc::now() + chrono::Duration::minutes(mins as i64);
        let (tx, rx) = oneshot::channel::<()>();
        guard.insert(project.clone(), (deadline, tx));
        drop(guard);

        let reg = self.clone();
        let proj = project.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = rx => {
                    info!("Radar KEV maintenance countdown cancelled for '{}'", proj);
                }
                _ = tokio::time::sleep(Duration::from_secs(mins as u64 * 60)) => {
                    reg.pending.lock().unwrap().remove(&proj);
                    info!("Radar KEV maintenance countdown expired for '{}'; activating Caddy 503 maintenance", proj);
                    match state.set_project_maintenance(&proj, true, Some(reason.clone())).await {
                        Ok(()) => {
                            if let Ok(Some(row)) = state.db.get_project(&proj) {
                                if let Ok((manifest, _)) = berth_core::validate_repository(Path::new(&row.repo_path)) {
                                    if let Some(notif) = resolve_notifications(&manifest, &state.config) {
                                        let msg = format!(
                                            "Caddy 503 maintenance ACTIVATED automatically after KEV grace window.\nReason: {}\nRestore with: berth-deploy radar maintenance {} off",
                                            reason, proj
                                        );
                                        let _ = send_notification(notif, &proj, "urgent", &msg).await;
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            warn!("Failed to activate automatic Caddy 503 maintenance for '{}': {:#}", proj, err);
                        }
                    }
                }
            }
        });

        (deadline, true)
    }
}

/// Evaluate whether a Radar report should block a `berth-deploy update` rollout.
pub fn should_block_deploy(report: &RadarReport, thresholds: &RadarThresholds) -> Option<String> {
    if report.has_kev {
        let kev_ids: Vec<&str> = report
            .advisories
            .iter()
            .filter(|a| a.kev)
            .map(|a| a.id.as_str())
            .take(5)
            .collect();
        return Some(format!(
            "Radar blocked rollout: actively exploited CISA KEV advisory detected ({}). Pass --skip-radar to override.",
            kev_ids.join(", ")
        ));
    }
    if let Some(limit) = thresholds.block_deploy {
        if report.max_score >= limit {
            return Some(format!(
                "Radar blocked rollout: max CVSS {:.1} >= blockDeploy threshold {:.1}. Pass --skip-radar to override.",
                report.max_score, limit
            ));
        }
    }
    None
}

/// Standalone local repository scan (no daemon required). Ideal for local agents & CI.
/// Auto-detects a production lockfile if neither `--lockfile` nor `deploy.jsonc` specifies one,
/// always excludes `devDependencies`, enriches with CISA KEV + FIRST EPSS, and applies `radar-ignore.jsonc`.
pub async fn scan_local_repo(
    repo_path: &Path,
    trivy_bin: &str,
    cache_dir: &Path,
    explicit_images: &[String],
    explicit_lockfile: Option<&str>,
    skip_images: bool,
) -> Result<RadarReport> {
    let manifest_opt = berth_core::validate_repository(repo_path)
        .ok()
        .map(|(m, _)| m);
    let project_name = manifest_opt
        .as_ref()
        .map(|m| m.project.name.clone())
        .or_else(|| {
            repo_path
                .canonicalize()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_else(|| "local".into());

    let radar_cfg = manifest_opt
        .as_ref()
        .and_then(|m| m.radar.as_config().cloned())
        .unwrap_or_default();

    let mut warnings = Vec::new();
    let mut raw_advisories = Vec::new();

    // 1. Docker image scan(s) unless --no-image
    if !skip_images {
        if !explicit_images.is_empty() {
            for img in explicit_images {
                match run_trivy_image(trivy_bin, img).await {
                    Ok(stdout) => match parse_trivy_json(&stdout, &format!("image:{}", img)) {
                        Ok(mut found) => raw_advisories.append(&mut found),
                        Err(e) => warnings.push(format!(
                            "failed to parse Trivy output for image '{}': {}",
                            img, e
                        )),
                    },
                    Err(e) => {
                        warnings.push(format!("trivy image scan for '{}' skipped: {}", img, e))
                    }
                }
            }
        } else if let Some(manifest) = &manifest_opt {
            let services: Vec<String> = if radar_cfg.scan.images.is_empty() {
                vec![manifest.deploy.rollout_service.clone()]
            } else {
                radar_cfg.scan.images.clone()
            };
            for svc in &services {
                if let Some(image_ref) =
                    resolve_service_image_ref(repo_path, manifest, None, svc).await
                {
                    match run_trivy_image(trivy_bin, &image_ref).await {
                        Ok(stdout) => match parse_trivy_json(&stdout, &format!("image:{}", svc)) {
                            Ok(mut found) => raw_advisories.append(&mut found),
                            Err(e) => warnings.push(format!(
                                "failed to parse Trivy output for image '{}': {}",
                                svc, e
                            )),
                        },
                        Err(e) => {
                            warnings.push(format!("trivy image scan for '{}' skipped: {}", svc, e))
                        }
                    }
                } else {
                    warnings.push(format!(
                        "no local Docker image resolved for service '{}' (pass --no-image or --image <ref>)",
                        svc
                    ));
                }
            }
        }
    }

    // 2. Production-only lockfile scan (never devDependencies)
    let lockfile_rel = explicit_lockfile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            radar_cfg
                .scan
                .prod_lockfile
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| detect_default_lockfile(repo_path));

    if let Some(rel) = lockfile_rel {
        let lock_path = if Path::new(&rel).is_absolute() {
            std::path::PathBuf::from(&rel)
        } else {
            repo_path.join(&rel)
        };
        if lock_path.is_file() {
            match run_trivy_fs_prod(trivy_bin, &lock_path).await {
                Ok(stdout) => match parse_trivy_json(&stdout, &format!("lockfile:{}", rel)) {
                    Ok(mut found) => raw_advisories.append(&mut found),
                    Err(e) => warnings.push(format!(
                        "failed to parse Trivy lockfile output for '{}': {}",
                        rel, e
                    )),
                },
                Err(e) => {
                    warnings.push(format!("trivy lockfile scan for '{}' skipped: {}", rel, e))
                }
            }
        } else {
            warnings.push(format!("lockfile not found: {}", rel));
        }
    } else if skip_images && explicit_images.is_empty() {
        warnings.push("no production lockfile detected at repository root".into());
    }

    // 3. CISA KEV enrichment (24h cache, fail-open)
    let kev_set = match load_kev_catalog(cache_dir).await {
        Ok(set) => set,
        Err(e) => {
            warnings.push(format!(
                "CISA KEV enrichment unavailable (fail-open): {}",
                e
            ));
            HashSet::new()
        }
    };
    for adv in &mut raw_advisories {
        if kev_set.contains(&adv.id.to_ascii_uppercase()) {
            adv.kev = true;
        }
    }

    let mut deduped = merge_and_dedupe_advisories(raw_advisories);

    // 4. Optional FIRST EPSS enrichment (fail-open)
    let cve_ids: Vec<String> = deduped
        .iter()
        .map(|a| a.id.to_ascii_uppercase())
        .filter(|id| id.starts_with("CVE-"))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !cve_ids.is_empty() {
        match fetch_epss_scores(&cve_ids).await {
            Ok(scores) => {
                for adv in &mut deduped {
                    if let Some(s) = scores.get(&adv.id.to_ascii_uppercase()) {
                        adv.epss = Some(*s);
                    }
                }
            }
            Err(e) => warnings.push(format!(
                "FIRST EPSS enrichment unavailable (fail-open): {}",
                e
            )),
        }
    }

    // 5. Apply deploy/radar-ignore.jsonc (with mandatory expiry checks)
    let (ignore_entries, ignore_warnings) = load_ignore_entries(repo_path, &radar_cfg);
    warnings.extend(ignore_warnings);
    let today = Utc::now().date_naive();
    let (active_advisories, ignored_count, expired_ignores) =
        apply_ignores(deduped, &ignore_entries, today);
    if !expired_ignores.is_empty() {
        warnings.push(format!(
            "{} ignore entry(s) in radar-ignore have expired and no longer suppress alerts",
            expired_ignores.len()
        ));
    }

    let max_score = active_advisories
        .iter()
        .map(|a| a.score)
        .fold(0.0f32, f32::max);
    let has_kev = active_advisories.iter().any(|a| a.kev);

    Ok(RadarReport {
        project: project_name,
        checked_at: Utc::now(),
        max_score,
        has_kev,
        maintenance_active: false,
        maintenance_reason: None,
        maintenance_grace_until: None,
        scanner_warnings: warnings,
        advisories: active_advisories,
        ignored_count,
        expired_ignores,
    })
}

pub fn detect_default_lockfile(repo_path: &Path) -> Option<String> {
    const CANDIDATES: &[&str] = &[
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "Cargo.lock",
        "go.sum",
        "uv.lock",
        "poetry.lock",
    ];
    for name in CANDIDATES {
        if repo_path.join(name).is_file() {
            return Some((*name).to_string());
        }
    }
    None
}

/// Scan production artifacts for a project using Trivy (fail-open on scanner/network issues),
/// enrich with CISA KEV + FIRST EPSS, and apply `deploy/radar-ignore.jsonc` suppressions.
#[allow(clippy::too_many_arguments)]
pub async fn scan_project_artifacts(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    radar_cfg: &RadarConfig,
    maintenance_active: bool,
    maintenance_reason: Option<String>,
    maintenance_grace_until: Option<DateTime<Utc>>,
    log: Option<&JobLogWriter>,
) -> RadarReport {
    let mut warnings = Vec::new();
    let mut raw_advisories = Vec::new();

    let services: Vec<String> = if radar_cfg.scan.images.is_empty() {
        vec![manifest.deploy.rollout_service.clone()]
    } else {
        radar_cfg.scan.images.clone()
    };

    for svc in &services {
        match resolve_service_image_ref(repo_path, manifest, override_path, svc).await {
            Some(image_ref) => {
                if let Some(l) = log {
                    l.line(format!(
                        "Scanning image for service '{}' ({})...",
                        svc, image_ref
                    ));
                }
                match run_trivy_image(&config.trivy_bin, &image_ref).await {
                    Ok(stdout) => match parse_trivy_json(&stdout, &format!("image:{}", svc)) {
                        Ok(mut found) => raw_advisories.append(&mut found),
                        Err(e) => warnings.push(format!(
                            "failed to parse Trivy output for image '{}': {}",
                            svc, e
                        )),
                    },
                    Err(e) => {
                        warnings.push(format!("trivy image scan for '{}' skipped: {}", svc, e))
                    }
                }
            }
            None => warnings.push(format!(
                "could not resolve Docker image for service '{}' (is it built/running?)",
                svc
            )),
        }
    }

    if let Some(lockfile_rel) = radar_cfg
        .scan
        .prod_lockfile
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let lock_path = repo_path.join(lockfile_rel);
        if lock_path.is_file() {
            if let Some(l) = log {
                l.line(format!(
                    "Scanning production lockfile '{}' (excluding devDependencies)...",
                    lockfile_rel
                ));
            }
            match run_trivy_fs_prod(&config.trivy_bin, &lock_path).await {
                Ok(stdout) => {
                    match parse_trivy_json(&stdout, &format!("lockfile:{}", lockfile_rel)) {
                        Ok(mut found) => raw_advisories.append(&mut found),
                        Err(e) => warnings.push(format!(
                            "failed to parse Trivy lockfile output for '{}': {}",
                            lockfile_rel, e
                        )),
                    }
                }
                Err(e) => warnings.push(format!(
                    "trivy lockfile scan for '{}' skipped: {}",
                    lockfile_rel, e
                )),
            }
        } else {
            warnings.push(format!(
                "configured prodLockfile not found: {}",
                lockfile_rel
            ));
        }
    }

    // Load CISA KEV (24h local cache, fail-open)
    let kev_set = match load_kev_catalog(&config.radar_dir()).await {
        Ok(set) => set,
        Err(e) => {
            warnings.push(format!(
                "CISA KEV enrichment unavailable (fail-open): {}",
                e
            ));
            HashSet::new()
        }
    };

    for adv in &mut raw_advisories {
        if kev_set.contains(&adv.id.to_ascii_uppercase()) {
            adv.kev = true;
        }
    }

    let mut deduped = merge_and_dedupe_advisories(raw_advisories);

    // Optional FIRST EPSS enrichment (fail-open, 5s timeout)
    let cve_ids: Vec<String> = deduped
        .iter()
        .map(|a| a.id.to_ascii_uppercase())
        .filter(|id| id.starts_with("CVE-"))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !cve_ids.is_empty() {
        match fetch_epss_scores(&cve_ids).await {
            Ok(scores) => {
                for adv in &mut deduped {
                    if let Some(s) = scores.get(&adv.id.to_ascii_uppercase()) {
                        adv.epss = Some(*s);
                    }
                }
            }
            Err(e) => warnings.push(format!(
                "FIRST EPSS enrichment unavailable (fail-open): {}",
                e
            )),
        }
    }

    // Load and apply ignore entries (mandatory expiry dates)
    let (ignore_entries, ignore_warnings) = load_ignore_entries(repo_path, radar_cfg);
    warnings.extend(ignore_warnings);
    let today = Utc::now().date_naive();
    let (active_advisories, ignored_count, expired_ignores) =
        apply_ignores(deduped, &ignore_entries, today);

    if !expired_ignores.is_empty() {
        warnings.push(format!(
            "{} ignore entry(s) in radar-ignore have expired and no longer suppress alerts",
            expired_ignores.len()
        ));
    }

    let max_score = active_advisories
        .iter()
        .map(|a| a.score)
        .fold(0.0f32, f32::max);
    let has_kev = active_advisories.iter().any(|a| a.kev);

    RadarReport {
        project: manifest.project.name.clone(),
        checked_at: Utc::now(),
        max_score,
        has_kev,
        maintenance_active,
        maintenance_reason,
        maintenance_grace_until,
        scanner_warnings: warnings,
        advisories: active_advisories,
        ignored_count,
        expired_ignores,
    }
}

/// Persist report, dispatch deduped Telegram/webhook notifications, optionally push webapp banner
/// webhook, and schedule opt-in KEV auto-maintenance grace countdown if configured.
#[allow(clippy::too_many_arguments)]
pub async fn process_radar_report(
    state: &DaemonState,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    radar_cfg: &RadarConfig,
    mut report: RadarReport,
    push_webhook: bool,
    log: Option<&JobLogWriter>,
) -> Result<RadarReport> {
    let project = &manifest.project.name;

    // 1. Check opt-in auto-maintenance on critical KEV before persisting report
    let has_urgent_kev = report
        .advisories
        .iter()
        .any(|a| a.kev && a.score >= radar_cfg.thresholds.urgent);
    let mut grace_notice: Option<String> = None;

    if radar_cfg.thresholds.auto_maintenance_on_kev && has_urgent_kev && !report.maintenance_active
    {
        let top_kev = report
            .advisories
            .iter()
            .find(|a| a.kev && a.score >= radar_cfg.thresholds.urgent)
            .map(|a| format!("{} ({} {:.1})", a.id, a.package, a.score))
            .unwrap_or_else(|| "Critical KEV advisory".into());
        let (deadline, newly_scheduled) = state.radar_grace.schedule(
            state.clone(),
            project.clone(),
            radar_cfg.thresholds.maintenance_grace_minutes,
            format!("Auto-maintenance on KEV: {}", top_kev),
        );
        report.maintenance_grace_until = Some(deadline);
        if newly_scheduled {
            let msg = format!(
                "CRITICAL KEV DETECTED ({}). Automatic Caddy 503 maintenance will activate in {}m (at {}).\nCancel with: berth-deploy radar cancel-maintenance {}",
                top_kev,
                radar_cfg.thresholds.maintenance_grace_minutes,
                deadline.format("%H:%M UTC"),
                project
            );
            if let Some(l) = log {
                l.line(&msg);
            }
            grace_notice = Some(msg);
        }
    }

    // 2. Persist report to SQLite
    state.db.save_radar_report(&report)?;

    // 3. Deduplicated Telegram / notifications dispatch
    let notif_cfg = resolve_notifications(manifest, &state.config);
    let prev_seen = state.db.list_radar_seen(project).unwrap_or_default();
    let decision = compute_alert_transitions(&prev_seen, &report.advisories, &radar_cfg.thresholds);

    if let Some(notice) = grace_notice {
        if let Some(cfg) = notif_cfg {
            let _ = send_notification(cfg, project, "urgent", &notice).await;
        }
    }

    match &decision {
        RadarAlertDecision::Notify {
            severity,
            advisories,
        } => {
            let text = format_telegram_alert(project, &report, advisories);
            if let Some(l) = log {
                l.line(format!(
                    "Dispatching Radar alert ({}) for {} new/escalated advisory(s)",
                    severity,
                    advisories.len()
                ));
            }
            if let Some(cfg) = notif_cfg {
                if let Err(e) = send_notification(cfg, project, severity, &text).await {
                    warn!("Radar notification send failed for '{}': {}", project, e);
                }
            }
        }
        RadarAlertDecision::Recovered => {
            if let Some(l) = log {
                l.line(
                    "All previously alerted Radar advisories have cleared; sending recovery alert.",
                );
            }
            if let Some(cfg) = notif_cfg {
                let _ = send_notification(
                    cfg,
                    project,
                    "recovered",
                    "All previously alerted high/critical CVEs are now resolved.",
                )
                .await;
            }
        }
        RadarAlertDecision::Silent => {}
    }

    // Update `radar_seen` with current advisories >= notify threshold
    let seen_entries: Vec<(String, String, f32, bool)> = report
        .advisories
        .iter()
        .filter(|a| a.score >= radar_cfg.thresholds.notify || a.kev)
        .map(|a| (a.id.to_ascii_uppercase(), a.package.clone(), a.score, a.kev))
        .collect();
    let _ = state.db.replace_radar_seen(project, &seen_entries);

    // 4. Optional webapp banner webhook push
    if push_webhook {
        if let Some(wh) = &radar_cfg.webhook {
            if let Err(e) = push_radar_webhook(
                repo_path,
                manifest,
                override_path,
                wh,
                &radar_cfg.thresholds,
                &report,
            )
            .await
            {
                let warn_msg = format!("webapp banner webhook push failed (fail-open): {:#}", e);
                if let Some(l) = log {
                    l.line(&warn_msg);
                }
                warn!("[{}] {}", project, warn_msg);
            } else if let Some(l) = log {
                l.line("Pushed Radar banner payload to webapp webhook.");
            }
        }
    }

    Ok(report)
}

#[derive(Debug, Clone, PartialEq)]
pub enum RadarAlertDecision {
    Silent,
    Recovered,
    Notify {
        severity: &'static str,
        advisories: Vec<RadarAdvisory>,
    },
}

fn score_tier(score: f32, kev: bool, t: &RadarThresholds) -> u8 {
    if kev && score >= t.urgent {
        4
    } else if score >= t.urgent || kev {
        3
    } else if score >= t.banner {
        2
    } else if score >= t.notify {
        1
    } else {
        0
    }
}

/// Pure stateful alert transition logic for deduplicating Telegram notifications.
pub fn compute_alert_transitions(
    prev_seen: &[RadarSeenRow],
    active: &[RadarAdvisory],
    thresholds: &RadarThresholds,
) -> RadarAlertDecision {
    let mut prev_map: HashMap<(String, String), &RadarSeenRow> = HashMap::new();
    for row in prev_seen {
        prev_map.insert(
            (
                row.cve_id.to_ascii_uppercase(),
                row.package.to_ascii_lowercase(),
            ),
            row,
        );
    }

    let eligible: Vec<&RadarAdvisory> = active
        .iter()
        .filter(|a| score_tier(a.score, a.kev, thresholds) >= 1)
        .collect();

    if eligible.is_empty() {
        if !prev_seen.is_empty() {
            return RadarAlertDecision::Recovered;
        }
        return RadarAlertDecision::Silent;
    }

    let mut triggered = Vec::new();
    let mut highest_tier = 0u8;

    for adv in &eligible {
        let cur_tier = score_tier(adv.score, adv.kev, thresholds);
        let key = (
            adv.id.to_ascii_uppercase(),
            adv.package.to_ascii_lowercase(),
        );
        let should_notify = match prev_map.get(&key) {
            None => true,
            Some(prev) => {
                let prev_tier = score_tier(prev.max_score, prev.kev, thresholds);
                cur_tier > prev_tier || (adv.kev && !prev.kev)
            }
        };
        if should_notify {
            highest_tier = highest_tier.max(cur_tier);
            triggered.push((*adv).clone());
        }
    }

    if triggered.is_empty() {
        RadarAlertDecision::Silent
    } else {
        let severity = match highest_tier {
            3 | 4 => "urgent",
            2 => "error",
            _ => "warning",
        };
        RadarAlertDecision::Notify {
            severity,
            advisories: triggered,
        }
    }
}

fn format_telegram_alert(
    project: &str,
    report: &RadarReport,
    triggered: &[RadarAdvisory],
) -> String {
    let mut lines = vec![format!(
        "Radar CVE alert for '{}' (max CVSS {:.1}, KEV={}, {} new/escalated):",
        project,
        report.max_score,
        if report.has_kev { "YES" } else { "no" },
        triggered.len()
    )];
    for adv in triggered.iter().take(8) {
        let kev_tag = if adv.kev { " [KEV]" } else { "" };
        let fix = adv
            .fixed_in
            .as_deref()
            .map(|f| format!(" -> fix {}", f))
            .unwrap_or_default();
        lines.push(format!(
            "• {} {:.1}{} | {}@{}{} ({})",
            adv.id, adv.score, kev_tag, adv.package, adv.version, fix, adv.source
        ));
    }
    if triggered.len() > 8 {
        lines.push(format!("... and {} more", triggered.len() - 8));
    }
    lines.push(format!("Inspect: berth-deploy radar status {}", project));
    lines.join("\n")
}

/// Push minimal advisory payload to an opt-in webapp webhook (`POST /api/internal/radar`).
pub async fn push_radar_webhook(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    wh: &RadarWebhookConfig,
    thresholds: &RadarThresholds,
    report: &RadarReport,
) -> Result<()> {
    let env = load_project_env(repo_path);
    let token = env
        .get(&wh.token_env)
        .filter(|v| !v.trim().is_empty())
        .with_context(|| format!("webhook token env '{}' is empty in .env", wh.token_env))?;

    let target_url = if let Some(explicit) = wh.url.as_deref().filter(|s| !s.trim().is_empty()) {
        explicit.to_string()
    } else {
        let svc = wh
            .service
            .as_deref()
            .context("radar.webhook.service missing")?;
        let port = wh.port.context("radar.webhook.port missing")?;
        let ip = resolve_container_bridge_ip(repo_path, manifest, override_path, svc).await?;
        format!("http://{}:{}{}", ip, port, wh.path)
    };

    let banner_advisories: Vec<RadarWebhookAdvisory> = report
        .advisories
        .iter()
        .filter(|a| a.score >= thresholds.banner || a.kev)
        .map(RadarWebhookAdvisory::from)
        .collect();

    let payload = RadarWebhookPayload {
        checked_at: report.checked_at,
        max_score: report.max_score,
        has_kev: report.has_kev,
        maintenance_active: report.maintenance_active,
        advisories: banner_advisories,
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let resp = client
        .post(&target_url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
        .with_context(|| format!("POST {} failed", target_url))?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "webhook {} returned HTTP {}",
            target_url,
            resp.status().as_u16()
        );
    }
    Ok(())
}

async fn resolve_container_bridge_ip(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    service: &str,
) -> Result<String> {
    let ps = compose_cmd(repo_path, manifest, override_path)
        .args(["ps", "-q", service])
        .output()
        .await
        .context("failed to run docker compose ps -q")?;
    let cid = String::from_utf8_lossy(&ps.stdout)
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
        .with_context(|| format!("no running container found for service '{}'", service))?;

    let inspect = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
            &cid,
        ])
        .output()
        .await
        .context("failed to inspect container network IP")?;
    let ip = String::from_utf8_lossy(&inspect.stdout)
        .split_whitespace()
        .find(|s| !s.is_empty())
        .map(String::from)
        .with_context(|| format!("container '{}' has no IPv4 bridge address", cid))?;
    Ok(ip)
}

async fn resolve_service_image_ref(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    service: &str,
) -> Option<String> {
    // 1. Prefer exact running/created image ID via `docker compose images -q <service>`
    if let Ok(out) = compose_cmd(repo_path, manifest, override_path)
        .args(["images", "-q", service])
        .output()
        .await
    {
        if out.status.success() {
            if let Some(id) = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .find(|s| !s.is_empty())
            {
                return Some(id.to_string());
            }
        }
    }
    // 2. Fall back to `docker compose config --images` matching `<project>-<service>`
    if let Ok(out) = compose_cmd(repo_path, manifest, override_path)
        .args(["config", "--images"])
        .output()
        .await
    {
        if out.status.success() {
            let exact = format!("{}-{}", manifest.project.name, service);
            let suffix = format!("-{}", service);
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if t == exact || t.ends_with(&suffix) {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

async fn run_trivy_image(trivy_bin: &str, image_ref: &str) -> Result<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(180),
        Command::new(trivy_bin)
            .args([
                "image",
                "--format",
                "json",
                "--severity",
                "HIGH,CRITICAL",
                "--quiet",
                image_ref,
            ])
            .output(),
    )
    .await
    .context("trivy image timed out after 180s")?
    .with_context(|| format!("failed to execute '{}' (is trivy installed?)", trivy_bin))?;

    if !out.status.success() {
        anyhow::bail!(
            "trivy image exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn run_trivy_fs_prod(trivy_bin: &str, lockfile_path: &Path) -> Result<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new(trivy_bin)
            .args([
                "fs",
                "--scanners",
                "vuln",
                "--include-dev-deps=false",
                "--format",
                "json",
                "--severity",
                "HIGH,CRITICAL",
                "--quiet",
            ])
            .arg(lockfile_path)
            .output(),
    )
    .await
    .context("trivy fs timed out after 120s")?
    .with_context(|| format!("failed to execute '{}' (is trivy installed?)", trivy_bin))?;

    if !out.status.success() {
        anyhow::bail!(
            "trivy fs exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, Deserialize)]
struct TrivyOutput {
    #[serde(rename = "Results", default)]
    results: Vec<TrivyResult>,
}

#[derive(Debug, Deserialize)]
struct TrivyResult {
    #[serde(rename = "Vulnerabilities", default)]
    vulnerabilities: Option<Vec<TrivyVulnerability>>,
}

#[derive(Debug, Deserialize)]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(rename = "PkgName")]
    pkg_name: String,
    #[serde(rename = "InstalledVersion", default)]
    installed_version: String,
    #[serde(rename = "FixedVersion", default)]
    fixed_version: Option<String>,
    #[serde(rename = "Severity", default)]
    severity: String,
    #[serde(rename = "Title", default)]
    title: Option<String>,
    #[serde(rename = "CVSS", default)]
    cvss: BTreeMap<String, TrivyCvssEntry>,
}

#[derive(Debug, Deserialize)]
struct TrivyCvssEntry {
    #[serde(rename = "V3Score", default)]
    v3_score: Option<f32>,
    #[serde(rename = "V2Score", default)]
    v2_score: Option<f32>,
}

/// Parse Trivy JSON output into `RadarAdvisory` items, preferring CVSS v3 scores over v2 and severity fallbacks.
pub fn parse_trivy_json(raw: &str, source_label: &str) -> Result<Vec<RadarAdvisory>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed: TrivyOutput = serde_json::from_str(raw).context("invalid Trivy JSON")?;
    let mut out = Vec::new();

    for res in parsed.results {
        let Some(vulns) = res.vulnerabilities else {
            continue;
        };
        for v in vulns {
            let score = extract_cvss_score(&v.cvss, &v.severity);
            let fixed_in = v
                .fixed_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            out.push(RadarAdvisory {
                id: v.id.trim().to_string(),
                package: v.pkg_name.trim().to_string(),
                version: v.installed_version.trim().to_string(),
                fixed_in,
                score,
                severity: if v.severity.is_empty() {
                    "UNKNOWN".into()
                } else {
                    v.severity.to_ascii_uppercase()
                },
                kev: false,
                epss: None,
                source: source_label.to_string(),
                title: v.title.filter(|t| !t.trim().is_empty()),
            });
        }
    }

    Ok(out)
}

fn extract_cvss_score(cvss: &BTreeMap<String, TrivyCvssEntry>, severity: &str) -> f32 {
    // Prefer NVD / GHSA / RedHat V3 scores, then any V3 score, then any V2 score, then severity heuristic.
    for preferred in ["nvd", "ghsa", "redhat", "bitnami"] {
        if let Some(entry) = cvss.get(preferred) {
            if let Some(s) = entry.v3_score {
                if s > 0.0 {
                    return (s * 10.0).round() / 10.0;
                }
            }
        }
    }
    let best_v3 = cvss
        .values()
        .filter_map(|e| e.v3_score)
        .filter(|s| *s > 0.0)
        .fold(0.0f32, f32::max);
    if best_v3 > 0.0 {
        return (best_v3 * 10.0).round() / 10.0;
    }
    let best_v2 = cvss
        .values()
        .filter_map(|e| e.v2_score)
        .filter(|s| *s > 0.0)
        .fold(0.0f32, f32::max);
    if best_v2 > 0.0 {
        return (best_v2 * 10.0).round() / 10.0;
    }
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" => 9.0,
        "HIGH" => 7.5,
        "MEDIUM" => 5.0,
        "LOW" => 2.0,
        _ => 0.0,
    }
}

/// Deduplicate advisories by `(id, package, version, source)` keeping the highest CVSS score,
/// then sort descending by `(kev, score, id)`.
pub fn merge_and_dedupe_advisories(advisories: Vec<RadarAdvisory>) -> Vec<RadarAdvisory> {
    let mut map: HashMap<(String, String, String, String), RadarAdvisory> = HashMap::new();
    for adv in advisories {
        let key = (
            adv.id.to_ascii_uppercase(),
            adv.package.to_ascii_lowercase(),
            adv.version.clone(),
            adv.source.clone(),
        );
        match map.get_mut(&key) {
            Some(existing) => {
                if adv.score > existing.score {
                    existing.score = adv.score;
                    existing.severity = adv.severity;
                }
                existing.kev = existing.kev || adv.kev;
                if existing.fixed_in.is_none() {
                    existing.fixed_in = adv.fixed_in;
                }
                if existing.title.is_none() {
                    existing.title = adv.title;
                }
                if let Some(ep) = adv.epss {
                    existing.epss = Some(existing.epss.map_or(ep, |e| e.max(ep)));
                }
            }
            None => {
                map.insert(key, adv);
            }
        }
    }
    let mut out: Vec<RadarAdvisory> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.kev
            .cmp(&a.kev)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.package.cmp(&b.package))
    });
    out
}

fn load_ignore_entries(
    repo_path: &Path,
    cfg: &RadarConfig,
) -> (Vec<RadarIgnoreEntry>, Vec<String>) {
    let Some(rel) = cfg.ignore_file.as_deref().filter(|s| !s.trim().is_empty()) else {
        return (Vec::new(), Vec::new());
    };
    let path = repo_path.join(rel);
    if !path.is_file() {
        return (Vec::new(), Vec::new());
    }
    match std::fs::read_to_string(&path) {
        Ok(raw) => match parse_jsonc::<RadarIgnoreFile>(&raw) {
            Ok(parsed) => (parsed.ignore, Vec::new()),
            Err(e) => (
                Vec::new(),
                vec![format!("failed to parse ignore file '{}': {}", rel, e)],
            ),
        },
        Err(e) => (
            Vec::new(),
            vec![format!("could not read ignore file '{}': {}", rel, e)],
        ),
    }
}

/// Filter advisories against non-expired ignore entries and return `(active, ignored_count, expired_ignores)`.
pub fn apply_ignores(
    advisories: Vec<RadarAdvisory>,
    ignores: &[RadarIgnoreEntry],
    today: NaiveDate,
) -> (Vec<RadarAdvisory>, usize, Vec<RadarIgnoreEntry>) {
    let mut active_ignores = Vec::new();
    let mut expired_ignores = Vec::new();
    for entry in ignores {
        if entry.is_expired_on(today) {
            expired_ignores.push(entry.clone());
        } else {
            active_ignores.push(entry);
        }
    }

    let mut kept = Vec::with_capacity(advisories.len());
    let mut ignored_count = 0usize;
    for adv in advisories {
        if active_ignores
            .iter()
            .any(|ig| ig.matches(&adv.id, &adv.package))
        {
            ignored_count += 1;
        } else {
            kept.push(adv);
        }
    }

    (kept, ignored_count, expired_ignores)
}

#[derive(Debug, Deserialize)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
}

async fn load_kev_catalog(radar_dir: &Path) -> Result<HashSet<String>> {
    std::fs::create_dir_all(radar_dir)?;
    let cache_path = radar_dir.join("kev-cache.json");

    if let Ok(meta) = std::fs::metadata(&cache_path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = modified.elapsed() {
                if age.as_secs() < KEV_CACHE_TTL_SECS {
                    if let Ok(raw) = std::fs::read_to_string(&cache_path) {
                        if let Ok(set) = parse_kev_json(&raw) {
                            return Ok(set);
                        }
                    }
                }
            }
        }
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    match client.get(KEV_FEED_URL).send().await {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await?;
            let set = parse_kev_json(&text)?;
            let tmp = radar_dir.join(".kev-cache.json.tmp");
            if std::fs::write(&tmp, &text).is_ok() {
                let _ = std::fs::rename(&tmp, &cache_path);
            }
            Ok(set)
        }
        Ok(resp) => {
            if let Ok(raw) = std::fs::read_to_string(&cache_path) {
                if let Ok(set) = parse_kev_json(&raw) {
                    return Ok(set);
                }
            }
            anyhow::bail!("CISA KEV HTTP {}", resp.status().as_u16())
        }
        Err(err) => {
            if let Ok(raw) = std::fs::read_to_string(&cache_path) {
                if let Ok(set) = parse_kev_json(&raw) {
                    return Ok(set);
                }
            }
            Err(err.into())
        }
    }
}

fn parse_kev_json(raw: &str) -> Result<HashSet<String>> {
    let cat: KevCatalog = serde_json::from_str(raw).context("invalid CISA KEV JSON")?;
    Ok(cat
        .vulnerabilities
        .into_iter()
        .map(|v| v.cve_id.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect())
}

#[derive(Debug, Deserialize)]
struct EpssResponse {
    #[serde(default)]
    data: Vec<EpssItem>,
}

#[derive(Debug, Deserialize)]
struct EpssItem {
    cve: String,
    epss: String,
}

async fn fetch_epss_scores(cve_ids: &[String]) -> Result<HashMap<String, f32>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut out = HashMap::new();
    for chunk in cve_ids.chunks(50) {
        let joined = chunk.join(",");
        let resp = client
            .get(EPSS_API_URL)
            .query(&[("cve", joined.as_str())])
            .send()
            .await?;
        if !resp.status().is_success() {
            continue;
        }
        if let Ok(parsed) = resp.json::<EpssResponse>().await {
            for item in parsed.data {
                if let Ok(val) = item.epss.parse::<f32>() {
                    out.insert(item.cve.to_ascii_uppercase(), val);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_adv(id: &str, pkg: &str, score: f32, kev: bool) -> RadarAdvisory {
        RadarAdvisory {
            id: id.into(),
            package: pkg.into(),
            version: "1.0.0".into(),
            fixed_in: Some("1.0.1".into()),
            score,
            severity: if score >= 9.0 { "CRITICAL" } else { "HIGH" }.into(),
            kev,
            epss: None,
            source: "image:app".into(),
            title: Some("Sample".into()),
        }
    }

    #[test]
    fn parses_trivy_json_dedupes_and_applies_ignores() {
        let trivy = r#"{
          "Results": [
            {
              "Target": "app (alpine)",
              "Vulnerabilities": [
                {
                  "VulnerabilityID": "CVE-2026-1111",
                  "PkgName": "openssl",
                  "InstalledVersion": "3.1.0",
                  "FixedVersion": "3.1.4",
                  "Severity": "CRITICAL",
                  "Title": "OpenSSL RCE",
                  "CVSS": {
                    "nvd": { "V3Score": 9.8, "V2Score": 7.5 },
                    "redhat": { "V3Score": 9.1 }
                  }
                },
                {
                  "VulnerabilityID": "CVE-2026-1111",
                  "PkgName": "openssl",
                  "InstalledVersion": "3.1.0",
                  "Severity": "HIGH",
                  "CVSS": { "ghsa": { "V3Score": 8.0 } }
                },
                {
                  "VulnerabilityID": "CVE-2026-2222",
                  "PkgName": "lodash",
                  "InstalledVersion": "4.17.20",
                  "Severity": "HIGH",
                  "CVSS": { "nvd": { "V2Score": 7.2 } }
                },
                {
                  "VulnerabilityID": "GHSA-aaaa-bbbb-cccc",
                  "PkgName": "undici",
                  "InstalledVersion": "6.0.0",
                  "Severity": "CRITICAL",
                  "CVSS": {}
                }
              ]
            }
          ]
        }"#;

        let parsed = parse_trivy_json(trivy, "image:app").unwrap();
        assert_eq!(parsed.len(), 4);

        let deduped = merge_and_dedupe_advisories(parsed);
        assert_eq!(deduped.len(), 3);
        assert_eq!(deduped[0].id, "CVE-2026-1111");
        assert!((deduped[0].score - 9.8).abs() < 0.01);
        assert_eq!(deduped[1].id, "GHSA-aaaa-bbbb-cccc");
        assert!((deduped[1].score - 9.0).abs() < 0.01); // CRITICAL fallback
        assert_eq!(deduped[2].id, "CVE-2026-2222");
        assert!((deduped[2].score - 7.2).abs() < 0.01); // V2 fallback

        let ignores = vec![
            RadarIgnoreEntry {
                id: "CVE-2026-2222".into(),
                package: Some("lodash".into()),
                reason: "Not reachable".into(),
                expires_at: "2027-01-01".into(),
            },
            RadarIgnoreEntry {
                id: "CVE-2026-1111".into(),
                package: None,
                reason: "Old temporary exception".into(),
                expires_at: "2025-01-01".into(),
            },
        ];
        let today = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let (kept, ignored_count, expired) = apply_ignores(deduped, &ignores, today);
        assert_eq!(ignored_count, 1);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, "CVE-2026-1111");
        // Expired ignore does NOT suppress CVE-2026-1111
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().any(|a| a.id == "CVE-2026-1111"));
    }

    #[test]
    fn deduplicates_escalates_and_recovers_telegram_alerts() {
        let t = RadarThresholds::default();
        let a1 = sample_adv("CVE-2026-0001", "express", 7.5, false);

        // 1. New CVE >= 7.0 -> notify warning
        let d1 = compute_alert_transitions(&[], std::slice::from_ref(&a1), &t);
        assert!(matches!(
            d1,
            RadarAlertDecision::Notify {
                severity: "warning",
                ..
            }
        ));

        // 2. Unchanged on next scan -> silent
        let seen1 = vec![RadarSeenRow {
            project: "hut".into(),
            cve_id: "CVE-2026-0001".into(),
            package: "express".into(),
            max_score: 7.5,
            kev: false,
            last_notified_at: Utc::now(),
        }];
        let d2 = compute_alert_transitions(&seen1, std::slice::from_ref(&a1), &t);
        assert_eq!(d2, RadarAlertDecision::Silent);

        // 3. Tier upgrade (7.5 -> 8.6) -> notify error
        let a1_upgraded = sample_adv("CVE-2026-0001", "express", 8.6, false);
        let d3 = compute_alert_transitions(&seen1, std::slice::from_ref(&a1_upgraded), &t);
        assert!(matches!(
            d3,
            RadarAlertDecision::Notify {
                severity: "error",
                ..
            }
        ));

        // 4. KEV flip (false -> true) even at same score -> notify urgent
        let a1_kev = sample_adv("CVE-2026-0001", "express", 7.5, true);
        let d4 = compute_alert_transitions(&seen1, std::slice::from_ref(&a1_kev), &t);
        assert!(matches!(
            d4,
            RadarAlertDecision::Notify {
                severity: "urgent",
                ..
            }
        ));

        // 5. All cleared -> recovered
        let d5 = compute_alert_transitions(&seen1, &[], &t);
        assert_eq!(d5, RadarAlertDecision::Recovered);
    }

    #[test]
    fn deploy_gate_blocks_on_threshold_or_kev() {
        let t = RadarThresholds::default();
        let mut r = RadarReport {
            project: "hut".into(),
            checked_at: Utc::now(),
            max_score: 8.8,
            has_kev: false,
            maintenance_active: false,
            maintenance_reason: None,
            maintenance_grace_until: None,
            scanner_warnings: vec![],
            advisories: vec![sample_adv("CVE-2026-0002", "foo", 8.8, false)],
            ignored_count: 0,
            expired_ignores: vec![],
        };
        assert!(should_block_deploy(&r, &t).is_none());

        r.max_score = 9.6;
        assert!(should_block_deploy(&r, &t).is_some());

        r.max_score = 7.8;
        r.has_kev = true;
        r.advisories[0].kev = true;
        assert!(should_block_deploy(&r, &t).is_some());
    }

    #[tokio::test]
    async fn local_scan_detects_lockfile_and_fails_open_without_trivy() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n",
        )
        .unwrap();
        assert_eq!(
            detect_default_lockfile(tmp.path()).as_deref(),
            Some("pnpm-lock.yaml")
        );

        let cache_dir = tmp.path().join("cache");
        let report = scan_local_repo(
            tmp.path(),
            "nonexistent-trivy-binary-for-test",
            &cache_dir,
            &[],
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(report.max_score, 0.0);
        assert!(report
            .scanner_warnings
            .iter()
            .any(|w| w.contains("trivy lockfile scan for 'pnpm-lock.yaml' skipped")));
    }
}
