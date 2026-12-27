use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use berth_core::envfile::{
    atomic_write_secret_file, diff_env, is_sensitive, render_env_file, stack_fingerprint,
    tidy_and_fill, validate_env,
};
use berth_core::jsonc::parse_jsonc;
use berth_core::manifest::{IngressConfig, Manifest};
use berth_core::radar::RadarReport;
use berth_core::rpc::*;
use berth_core::server_config::ServerConfig;
use berth_core::step::StepFile;
use chrono::Utc;
use futures_util::future::join_all;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{error, info, warn};

use crate::backup::{
    backup_postgres, backup_volumes_and_commands, list_local_backups, recover_project_from_offsite,
    resolve_offsite, restore_backup, upload_offsite, verify_postgres_backup,
};
use crate::caddy::{
    ensure_edge_caddy, is_edge_caddy_running, reload_edge_caddy, remove_project_site,
    sync_project_site_with_maintenance,
};
use crate::certs::{install_certificates, installed_cert_days_remaining};
use crate::compose::{
    build_images, down_stack, ensure_edge_override, list_rollback_tags, load_project_env,
    prune_after_deploy, rollback_to_tag, rollout_stack, service_statuses,
    tag_and_prune_rollback_images, validate_compose_config, volume_exists,
};
use crate::db::{ProjectRow, StateDb};
use crate::git;
use crate::logs::{read_log_file, JobLogWriter, LogHub};
use crate::monitor::{
    disk_used_percent, resolve_notifications, run_health_checks, send_notification,
};
use crate::offsite::S3Client;
use crate::pgweb::PgwebRegistry;
use crate::radar::{
    process_radar_report, push_radar_webhook, resolve_radar_config, scan_project_artifacts,
    should_block_deploy, MaintenanceGraceRegistry,
};
use crate::radar_ui::RadarUiRegistry;
use crate::scheduler::spawn_background_loops;
use crate::self_update::perform_self_update;
use crate::steps::{
    check_pg_ledger_schema, list_steps_status, read_applied_steps, run_pending_steps,
};
use crate::tasks::run_task;

#[derive(Clone)]
pub struct DaemonState {
    pub config: Arc<ServerConfig>,
    pub db: StateDb,
    pub logs: LogHub,
    pub pgweb: PgwebRegistry,
    pub radar_grace: MaintenanceGraceRegistry,
    pub radar_ui: RadarUiRegistry,
    project_locks: Arc<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>>,
    active_jobs: Arc<Mutex<HashMap<String, (i64, String)>>>,
}

impl DaemonState {
    pub fn new(config: ServerConfig) -> Result<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        std::fs::create_dir_all(&config.projects_dir)?;
        let db = StateDb::open(&config.db_path())?;
        Ok(Self {
            config: Arc::new(config),
            db,
            logs: LogHub::new(),
            pgweb: PgwebRegistry::default(),
            radar_grace: MaintenanceGraceRegistry::default(),
            radar_ui: RadarUiRegistry::default(),
            project_locks: Arc::new(Mutex::new(HashMap::new())),
            active_jobs: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn lock_for(&self, project: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self.project_locks.lock().unwrap();
        guard
            .entry(project.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn set_active_job(&self, project: &str, job_id: i64, action: &str) {
        self.active_jobs
            .lock()
            .unwrap()
            .insert(project.to_string(), (job_id, action.to_string()));
    }

    fn clear_active_job(&self, project: &str) {
        self.active_jobs.lock().unwrap().remove(project);
    }

    fn get_active_job(&self, project: &str) -> Option<(i64, String)> {
        self.active_jobs.lock().unwrap().get(project).cloned()
    }

    fn spawn_project_job<F, Fut>(
        &self,
        project: String,
        action: String,
        f: F,
    ) -> Result<(i64, String, String)>
    where
        F: FnOnce(DaemonState, JobLogWriter) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<String>> + Send + 'static,
    {
        if let Some((running_id, running_act)) = self.get_active_job(&project) {
            bail!(
                "project '{}' already has a running job (#{} {})",
                project,
                running_id,
                running_act
            );
        }

        let job = self.db.create_job(&project, &action, "")?;
        let writer = self
            .logs
            .open_writer(&self.config.logs_dir(), &project, &action, job.id)?;
        self.db
            .update_job_log_path(job.id, &writer.path.to_string_lossy())?;
        self.set_active_job(&project, job.id, &action);

        let state = self.clone();
        let proj = project.clone();
        let act = action.clone();
        let job_id = job.id;

        tokio::spawn(async move {
            let lock = state.lock_for(&proj);
            let _guard = lock.lock().await;
            writer.line(format!("Started job #{} ({} on '{}')", job_id, act, proj));

            let res = f(state.clone(), writer.clone()).await;
            let (status, summary) = match res {
                Ok(msg) => {
                    writer.line(format!("SUCCEEDED: {}", msg));
                    (JobStatus::Succeeded, msg)
                }
                Err(err) => {
                    let msg = format!("{:#}", err);
                    writer.line(format!("FAILED: {}", msg));
                    (JobStatus::Failed, msg)
                }
            };

            let _ = state.db.finish_job(job_id, status, &summary);
            state.clear_active_job(&proj);
            state.logs.broadcast(RpcEvent::JobFinished {
                job_id,
                project: proj.clone(),
                status,
                summary,
            });
            // Keep ring buffer for 60s so late subscribers see tail before cleanup
            let logs = state.logs.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                logs.remove_job_buffer(job_id);
            });
        });

        Ok((job.id, project, action))
    }

    pub async fn start_backup_job(
        &self,
        project: String,
        include_volumes: bool,
        upload_to_offsite: bool,
    ) -> Result<(i64, String, String)> {
        let proj_row = self
            .db
            .get_project(&project)?
            .with_context(|| format!("unknown project '{}'", project))?;
        self.spawn_project_job(project, "backup".into(), move |state, log| async move {
            let repo_path = PathBuf::from(&proj_row.repo_path);
            let (manifest, _) = berth_core::validate_repository(&repo_path)?;
            let ov = ensure_edge_override(&state.config, &manifest)?;
            let mut created = Vec::new();
            if let Some(p) =
                backup_postgres(&state.config, &repo_path, &manifest, ov.as_deref(), &log).await?
            {
                created.push(p);
                let _ = state
                    .db
                    .record_backup_time(&manifest.project.name, Utc::now());
            }
            if include_volumes {
                let vols = backup_volumes_and_commands(
                    &state.config,
                    &repo_path,
                    &manifest,
                    ov.as_deref(),
                    &log,
                )
                .await?;
                created.extend(vols);
            }
            if upload_to_offsite && !created.is_empty() {
                upload_offsite(&state.config, &repo_path, &manifest, &created, &log).await?;
            }
            Ok(format!("created {} backup artifact(s)", created.len()))
        })
    }

    pub async fn start_verify_job(
        &self,
        project: String,
        backup_file: Option<String>,
    ) -> Result<(i64, String, String)> {
        let proj_row = self
            .db
            .get_project(&project)?
            .with_context(|| format!("unknown project '{}'", project))?;
        self.spawn_project_job(project, "verify".into(), move |state, log| async move {
            let repo_path = PathBuf::from(&proj_row.repo_path);
            let (manifest, _) = berth_core::validate_repository(&repo_path)?;
            let ov = ensure_edge_override(&state.config, &manifest)?;
            let res = verify_postgres_backup(
                &state.config,
                &repo_path,
                &manifest,
                ov.as_deref(),
                backup_file.as_deref(),
                &log,
            )
            .await;
            let _ = state
                .db
                .record_verify_result(&manifest.project.name, Utc::now(), res.is_ok());
            res
        })
    }

    pub async fn start_radar_scan_job(
        &self,
        project: String,
        push_webhook: bool,
    ) -> Result<(i64, String, String)> {
        let proj_row = self
            .db
            .get_project(&project)?
            .with_context(|| format!("unknown project '{}'", project))?;
        self.spawn_project_job(project, "radar".into(), move |state, log| async move {
            let repo_path = PathBuf::from(&proj_row.repo_path);
            let (manifest, _) = berth_core::validate_repository(&repo_path)?;
            if manifest.radar.is_off() {
                bail!(
                    "radar is explicitly disabled ('off') in deploy.jsonc for '{}'",
                    manifest.project.name
                );
            }
            let radar_cfg = resolve_radar_config(&manifest, &state.config).unwrap_or_default();
            let ov = ensure_edge_override(&state.config, &manifest)?;
            let fresh_row = state
                .db
                .get_project(&manifest.project.name)?
                .unwrap_or(proj_row);
            let grace_until = state.radar_grace.grace_until(&manifest.project.name);

            log.section(&format!("Radar CVE scan for '{}'", manifest.project.name));
            let report = scan_project_artifacts(
                &state.config,
                &repo_path,
                &manifest,
                ov.as_deref(),
                &radar_cfg,
                fresh_row.maintenance_active,
                fresh_row.maintenance_reason,
                grace_until,
                Some(&log),
            )
            .await;

            for w in &report.scanner_warnings {
                log.line(format!("WARN: {}", w));
            }

            let saved = process_radar_report(
                &state,
                &repo_path,
                &manifest,
                ov.as_deref(),
                &radar_cfg,
                report,
                push_webhook,
                Some(&log),
            )
            .await?;

            if saved.advisories.is_empty() {
                Ok("clean (0 high/critical production advisories)".into())
            } else {
                Ok(format!(
                    "max CVSS {:.1}{} — {} active advisory(s), {} ignored",
                    saved.max_score,
                    if saved.has_kev { " [KEV]" } else { "" },
                    saved.advisories.len(),
                    saved.ignored_count
                ))
            }
        })
    }

    pub fn collect_radar_reports(&self, project: Option<&str>) -> Result<Vec<RadarReport>> {
        let rows = match project {
            Some(p) => vec![self
                .db
                .get_project(p)?
                .with_context(|| format!("unknown project '{}'", p))?],
            None => self.db.list_projects()?,
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let grace_until = self.radar_grace.grace_until(&row.name);
            let report = match self.db.get_radar_report(&row.name)? {
                Some(mut r) => {
                    r.maintenance_active = row.maintenance_active;
                    r.maintenance_reason = row.maintenance_reason.clone();
                    r.maintenance_grace_until = grace_until;
                    r
                }
                None => RadarReport {
                    project: row.name.clone(),
                    checked_at: row.created_at,
                    max_score: 0.0,
                    has_kev: false,
                    maintenance_active: row.maintenance_active,
                    maintenance_reason: row.maintenance_reason.clone(),
                    maintenance_grace_until: grace_until,
                    scanner_warnings: vec!["No Radar scan recorded yet".into()],
                    advisories: Vec::new(),
                    ignored_count: 0,
                    expired_ignores: Vec::new(),
                },
            };
            out.push(report);
        }
        Ok(out)
    }

    pub async fn set_project_maintenance(
        &self,
        project: &str,
        enabled: bool,
        reason: Option<String>,
    ) -> Result<()> {
        let row = self
            .db
            .get_project(project)?
            .with_context(|| format!("unknown project '{}'", project))?;
        let repo_path = PathBuf::from(&row.repo_path);
        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
        if matches!(manifest.ingress, IngressConfig::Off {}) {
            bail!(
                "project '{}' has ingress mode 'off'; Caddy 503 maintenance is unavailable",
                project
            );
        }

        self.radar_grace.cancel(project);
        let env = load_project_env(&repo_path);
        let eff_reason = if enabled {
            Some(
                reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Security maintenance")
                    .to_string(),
            )
        } else {
            None
        };

        sync_project_site_with_maintenance(
            &self.config,
            &repo_path,
            &manifest,
            &env,
            eff_reason.as_deref(),
        )
        .await?;

        self.db
            .set_maintenance(project, enabled, eff_reason.as_deref())?;

        if let Some(mut saved) = self.db.get_radar_report(project)? {
            saved.maintenance_active = enabled;
            saved.maintenance_reason = eff_reason.clone();
            saved.maintenance_grace_until = None;
            let _ = self.db.save_radar_report(&saved);

            if let Some(radar_cfg) = resolve_radar_config(&manifest, &self.config) {
                if let Some(wh) = &radar_cfg.webhook {
                    let ov = ensure_edge_override(&self.config, &manifest).ok().flatten();
                    let _ = push_radar_webhook(
                        &repo_path,
                        &manifest,
                        ov.as_deref(),
                        wh,
                        &radar_cfg.thresholds,
                        &saved,
                    )
                    .await;
                }
            }
        }

        Ok(())
    }

    pub async fn cancel_maintenance_grace(&self, project: &str) -> bool {
        let cancelled = self.radar_grace.cancel(project);
        if cancelled {
            if let Ok(Some(mut saved)) = self.db.get_radar_report(project) {
                saved.maintenance_grace_until = None;
                let _ = self.db.save_radar_report(&saved);
            }
            if let Ok(Some(row)) = self.db.get_project(project) {
                if let Ok((manifest, _)) =
                    berth_core::validate_repository(Path::new(&row.repo_path))
                {
                    if let Some(notif) = resolve_notifications(&manifest, &self.config) {
                        let _ = send_notification(
                            notif,
                            project,
                            "info",
                            "Automatic Caddy 503 maintenance countdown was cancelled by operator.",
                        )
                        .await;
                    }
                }
            }
        }
        cancelled
    }

    async fn build_project_summary(&self, row: &ProjectRow) -> ProjectSummary {
        let repo_path = PathBuf::from(&row.repo_path);
        let manifest_opt = berth_core::validate_repository(&repo_path)
            .ok()
            .map(|(m, _)| m);
        let (running_job_id, running_action) = match self.get_active_job(&row.name) {
            Some((id, act)) => (Some(id), Some(act)),
            None => (None, None),
        };

        let mut env_apply_needed = false;
        let mut env_errors = 0usize;
        let env_and_ov = manifest_opt.as_ref().map(|manifest| {
            let env = load_project_env(&repo_path);
            env_errors = validate_env(&env, manifest).len();
            let fp = stack_fingerprint(&env, manifest);
            env_apply_needed = row.applied_env_fingerprint.as_deref() != Some(fp.as_str());
            let ov = ensure_edge_override(&self.config, manifest).ok().flatten();
            (manifest, env, ov)
        });

        let sha_fut = async { git::current_short_sha(&repo_path).await.ok() };
        let dirty_fut = async { git::is_dirty(&repo_path).await.unwrap_or(false) };
        let behind_fut =
            git::local_behind_count(&repo_path, row.deployed_sha.as_deref(), &row.branch);
        let svc_and_health_fut = async {
            if let Some((manifest, env, ov)) = env_and_ov.as_ref() {
                let services = service_statuses(&repo_path, manifest, ov.as_deref()).await;
                let health_checks = if !services.is_empty() {
                    run_health_checks(manifest, env).await
                } else {
                    Vec::new()
                };
                (services, health_checks)
            } else {
                (Vec::new(), Vec::new())
            }
        };
        let steps_fut = async {
            if let Some((manifest, _, ov)) = env_and_ov.as_ref() {
                if let Ok(steps) =
                    list_steps_status(&self.db, &repo_path, manifest, ov.as_deref()).await
                {
                    return steps.iter().filter(|s| s.applied_at.is_none()).count();
                }
            }
            0usize
        };

        let (current_sha, dirty_git, incoming_commits, (services, health_checks), pending_steps) = tokio::join!(
            sha_fut,
            dirty_fut,
            behind_fut,
            svc_and_health_fut,
            steps_fut
        );

        let cert_days_remaining =
            installed_cert_days_remaining(&self.config.caddy_dir(), &row.name);
        let deployed_sha = row
            .deployed_sha
            .as_deref()
            .map(|s| s.chars().take(7).collect());
        let radar_report = self.db.get_radar_report(&row.name).ok().flatten();

        ProjectSummary {
            name: row.name.clone(),
            git_url: row.git_url.clone(),
            branch: row.branch.clone(),
            current_sha,
            deployed_sha,
            last_deployed_at: row.last_deployed_at,
            incoming_commits,
            dirty_git,
            env_apply_needed,
            env_errors,
            pending_steps,
            running_job_id,
            running_action,
            services,
            health_checks,
            last_backup_at: row.last_backup_at,
            last_verify_ok: row.last_verify_ok,
            cert_days_remaining,
            pgweb_url: self.pgweb.active_url(&row.name),
            radar_max_score: radar_report.as_ref().map(|r| r.max_score),
            radar_has_kev: radar_report.as_ref().is_some_and(|r| r.has_kev),
            maintenance_active: row.maintenance_active,
        }
    }

    async fn storage_initialized(&self, manifest: &Manifest) -> bool {
        if let Some(pg) = manifest.storage.postgres.as_config() {
            if volume_exists(&manifest.project.name, &pg.volume).await {
                return true;
            }
        }
        false
    }

    async fn handle_request(&self, req: RpcRequest) -> Result<RpcResponse> {
        match req {
            RpcRequest::Ping => Ok(RpcResponse::Pong {
                version: env!("CARGO_PKG_VERSION").into(),
            }),
            RpcRequest::ServerStatus => {
                let projects = self.db.list_projects()?;
                let running = self.active_jobs.lock().unwrap().len();
                let (edge_caddy_running, disk_used_percent) = tokio::join!(
                    is_edge_caddy_running(&self.config),
                    disk_used_percent(&self.config.data_dir)
                );
                Ok(RpcResponse::ServerStatus(ServerStatusInfo {
                    version: env!("CARGO_PKG_VERSION").into(),
                    edge_caddy_running,
                    edge_network: self.config.edge_network.clone(),
                    disk_used_percent,
                    project_count: projects.len(),
                    running_jobs: running,
                }))
            }
            RpcRequest::ListProjects => {
                let rows = self.db.list_projects()?;
                let out = join_all(rows.iter().map(|r| self.build_project_summary(r))).await;
                Ok(RpcResponse::Projects(out))
            }
            RpcRequest::GetProject { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let summary = self.build_project_summary(&row).await;
                let repo_path = PathBuf::from(&row.repo_path);
                let manifest = berth_core::validate_repository(&repo_path)
                    .ok()
                    .map(|(m, _)| m);
                let env = load_project_env(&repo_path);
                let domains = match manifest.as_ref().map(|m| &m.ingress) {
                    Some(IngressConfig::Caddy { domains, .. }) => domains
                        .iter()
                        .filter_map(|k| env.get(k).cloned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                let has_postgres = manifest
                    .as_ref()
                    .map(|m| !m.storage.postgres.is_off())
                    .unwrap_or(false);
                let has_pgweb = manifest
                    .as_ref()
                    .and_then(|m| m.storage.postgres.as_config())
                    .map(|p| p.pgweb)
                    .unwrap_or(false);
                let volumes = manifest
                    .as_ref()
                    .map(|m| m.storage.volumes.iter().map(|v| v.name.clone()).collect())
                    .unwrap_or_default();
                let deploy_key_pub = row
                    .deploy_key_path
                    .as_deref()
                    .and_then(|p| std::fs::read_to_string(format!("{}.pub", p)).ok())
                    .map(|s| s.trim().to_string());
                let recent_jobs = self.db.list_jobs(Some(&project), 15)?;
                let recent_deployments = self.db.list_deployments(&project, 15)?;

                Ok(RpcResponse::ProjectDetail(Box::new(ProjectDetail {
                    summary,
                    repo_path: row.repo_path,
                    domains,
                    has_postgres,
                    has_pgweb,
                    volumes,
                    deploy_key_pub,
                    recent_jobs,
                    recent_deployments,
                })))
            }
            RpcRequest::OnboardPreflight {
                git_url,
                branch,
                name_override,
                generate_deploy_key,
            } => {
                let slug_hint = name_override
                    .clone()
                    .unwrap_or_else(|| derive_slug_from_url(&git_url));
                let (key_path, key_pub) = if generate_deploy_key {
                    let (p, pubk) =
                        git::ensure_deploy_key(&self.config.ssh_dir(), &slug_hint).await?;
                    (Some(p), Some(pubk))
                } else {
                    (None, None)
                };

                let tmp = tempfile::tempdir()?;
                let clone_dir = tmp.path().join("repo");
                if let Err(err) =
                    git::clone_repo(&git_url, branch.as_deref(), &clone_dir, key_path.as_deref())
                        .await
                {
                    return Ok(RpcResponse::Preflight(PreflightResult {
                        ok: false,
                        project_name: Some(slug_hint),
                        branch,
                        deploy_key_pub: key_pub,
                        issues: vec![format!("git clone failed: {}", err)],
                    }));
                }

                match berth_core::validate_repository(&clone_dir) {
                    Ok((manifest, issues)) => {
                        let mut msgs: Vec<String> =
                            issues.into_iter().map(|i| i.to_string()).collect();
                        // Also check docker compose config syntax if compose file exists
                        if msgs.is_empty() {
                            if let Err(e) =
                                validate_compose_config(&clone_dir, &manifest, None).await
                            {
                                msgs.push(e.to_string());
                            }
                        }
                        Ok(RpcResponse::Preflight(PreflightResult {
                            ok: msgs.is_empty(),
                            project_name: Some(
                                name_override.unwrap_or_else(|| manifest.project.name.clone()),
                            ),
                            branch: Some(branch.unwrap_or_else(|| manifest.project.branch.clone())),
                            deploy_key_pub: key_pub,
                            issues: msgs,
                        }))
                    }
                    Err(e) => Ok(RpcResponse::Preflight(PreflightResult {
                        ok: false,
                        project_name: Some(slug_hint),
                        branch,
                        deploy_key_pub: key_pub,
                        issues: vec![format!("incompatible repository: {:#}", e)],
                    })),
                }
            }
            RpcRequest::AddProject {
                git_url,
                branch,
                name_override,
                generate_deploy_key,
            } => {
                let slug_hint = name_override
                    .clone()
                    .unwrap_or_else(|| derive_slug_from_url(&git_url));
                let key_path = if generate_deploy_key {
                    let (p, _) = git::ensure_deploy_key(&self.config.ssh_dir(), &slug_hint).await?;
                    Some(p)
                } else {
                    None
                };

                let tmp = tempfile::tempdir_in(&self.config.projects_dir)?;
                let staging = tmp.path().join("checkout");
                git::clone_repo(&git_url, branch.as_deref(), &staging, key_path.as_deref()).await?;

                let (manifest, issues) = berth_core::validate_repository(&staging)?;
                if !issues.is_empty() {
                    let joined = issues
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join("\n");
                    bail!("repository failed validation:\n{}", joined);
                }

                let final_name = name_override.unwrap_or_else(|| manifest.project.name.clone());
                let final_branch = branch.unwrap_or_else(|| manifest.project.branch.clone());
                let final_dir = self.config.project_dir(&final_name);
                if final_dir.exists() {
                    bail!("project directory already exists: {}", final_dir.display());
                }

                std::fs::rename(&staging, &final_dir)?;

                // Initialize tidied .env with defaults and generated secrets
                let mut env = load_project_env(&final_dir);
                tidy_and_fill(&mut env, &manifest, false);
                let rendered = render_env_file(&env, &manifest);
                atomic_write_secret_file(&final_dir.join(".env"), rendered.as_bytes())?;

                let row = ProjectRow {
                    name: final_name.clone(),
                    git_url,
                    branch: final_branch,
                    repo_path: final_dir.to_string_lossy().to_string(),
                    deploy_key_path: key_path.map(|p| p.to_string_lossy().to_string()),
                    applied_env_fingerprint: None,
                    created_at: Utc::now(),
                    last_backup_at: None,
                    last_verify_at: None,
                    last_verify_ok: None,
                    deployed_sha: None,
                    last_deployed_at: None,
                    maintenance_active: false,
                    maintenance_reason: None,
                };
                self.db.upsert_project(&row)?;
                let summary = self.build_project_summary(&row).await;
                self.logs
                    .broadcast(RpcEvent::ProjectStatusUpdated(Box::new(summary.clone())));
                Ok(RpcResponse::Ok {
                    message: format!(
                        "Added project '{}'. Configure .env and run update/apply.",
                        final_name
                    ),
                })
            }
            RpcRequest::RemoveProject {
                project,
                delete_files,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let repo_path = PathBuf::from(&row.repo_path);
                if let Ok((manifest, _)) = berth_core::validate_repository(&repo_path) {
                    let ov = ensure_edge_override(&self.config, &manifest).ok().flatten();
                    let _ = down_stack(&repo_path, &manifest, ov.as_deref()).await;
                }
                let _ = remove_project_site(&self.config, &project).await;
                let _ = self.pgweb.close(&project).await;
                self.radar_grace.cancel(&project);
                self.db.delete_project(&project)?;
                if delete_files && repo_path.is_dir() {
                    let _ = std::fs::remove_dir_all(&repo_path);
                }
                Ok(RpcResponse::Ok {
                    message: format!("Removed project '{}'", project),
                })
            }
            RpcRequest::PlanUpdate {
                project,
                target_ref,
            } => {
                let plan = self.build_update_plan(&project, target_ref).await?;
                Ok(RpcResponse::UpdatePlan(Box::new(plan)))
            }
            RpcRequest::StartUpdate {
                project,
                force_rebuild,
                target_ref,
                skip_radar,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) =
                    self.spawn_project_job(project, "update".into(), move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let ssh_key = row.deploy_key_path.as_deref().map(Path::new);
                        let from_sha = row.deployed_sha.clone();

                        if git::is_dirty(&repo_path).await? {
                            bail!("working tree at {} has uncommitted changes; clean or commit them before updating", repo_path.display());
                        }

                        let fetch_section = match &target_ref {
                            Some(t) => format!("Fetching & advancing to {}", t),
                            None => format!("Fetching & advancing to origin/{}", row.branch),
                        };
                        log.section(&fetch_section);
                        let (target_sha, commits) = git::advance_to_ref(
                            &repo_path,
                            &row.branch,
                            target_ref.as_deref(),
                            ssh_key,
                        )
                        .await?;
                        if !commits.is_empty() {
                            log.line(format!("{} incoming commit(s):", commits.len()));
                            for c in &commits {
                                log.line(format!("  {}", c));
                            }
                        } else {
                            log.line(format!(
                                "Already at target commit {}.",
                                &target_sha[..target_sha.len().min(7)]
                            ));
                        }

                        log.section("Validating deploy.jsonc, steps, and .env");
                        let (manifest, issues) = berth_core::validate_repository(&repo_path)?;
                        if !issues.is_empty() {
                            bail!(
                                "manifest/step validation failed:\n{}",
                                issues
                                    .iter()
                                    .map(|i| i.to_string())
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            );
                        }

                        let mut env = load_project_env(&repo_path);
                        let initialized = state.storage_initialized(&manifest).await;
                        tidy_and_fill(&mut env, &manifest, initialized);
                        let env_errs = validate_env(&env, &manifest);
                        if !env_errs.is_empty() {
                            bail!(
                                ".env validation failed:\n{}",
                                env_errs
                                    .iter()
                                    .map(|e| format!("  {}: {}", e.key, e.message))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            );
                        }
                        let rendered_env = render_env_file(&env, &manifest);
                        atomic_write_secret_file(&repo_path.join(".env"), rendered_env.as_bytes())?;

                        // Ensure edge network & override
                        if !matches!(manifest.ingress, IngressConfig::Off {}) {
                            ensure_edge_caddy(&state.config).await?;
                        }
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        validate_compose_config(&repo_path, &manifest, ov.as_deref()).await?;

                        let sha = git::current_sha(&repo_path).await?;
                        let short_sha = git::current_short_sha(&repo_path).await?;

                        // Pre-deploy DB backup if DB is already initialized & running
                        if initialized && !manifest.storage.postgres.is_off() {
                            let _ = backup_postgres(
                                &state.config,
                                &repo_path,
                                &manifest,
                                ov.as_deref(),
                                &log,
                            )
                            .await
                            .map(|opt| {
                                if opt.is_some() {
                                    let _ = state
                                        .db
                                        .record_backup_time(&manifest.project.name, Utc::now());
                                }
                            });
                        }

                        build_images(
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &sha,
                            &short_sha,
                            force_rebuild,
                            &log,
                        )
                        .await?;
                        tag_and_prune_rollback_images(
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &short_sha,
                            &log,
                        )
                        .await?;

                        // Pre-rollout Radar CVE scan (fail-open on scanner/network error; --skip-radar bypasses)
                        let mut pre_rollout_radar = None;
                        if !skip_radar {
                            if let Some(radar_cfg) =
                                resolve_radar_config(&manifest, &state.config)
                            {
                                log.section("Pre-rollout Radar CVE scan");
                                let fresh_row = state
                                    .db
                                    .get_project(&manifest.project.name)
                                    .ok()
                                    .flatten();
                                let maint_active =
                                    fresh_row.as_ref().is_some_and(|r| r.maintenance_active);
                                let maint_reason =
                                    fresh_row.and_then(|r| r.maintenance_reason);
                                let grace_until =
                                    state.radar_grace.grace_until(&manifest.project.name);
                                let report = scan_project_artifacts(
                                    &state.config,
                                    &repo_path,
                                    &manifest,
                                    ov.as_deref(),
                                    &radar_cfg,
                                    maint_active,
                                    maint_reason,
                                    grace_until,
                                    Some(&log),
                                )
                                .await;
                                for w in &report.scanner_warnings {
                                    log.line(format!("WARN (Radar fail-open): {}", w));
                                }
                                let notable: Vec<_> = report
                                    .advisories
                                    .iter()
                                    .filter(|a| {
                                        a.score >= radar_cfg.thresholds.notify || a.kev
                                    })
                                    .collect();
                                if !notable.is_empty() {
                                    log.line(format!(
                                        "WARN: Radar found {} high/critical production advisory(s) (max CVSS {:.1}, KEV={})",
                                        notable.len(),
                                        report.max_score,
                                        report.has_kev
                                    ));
                                    for a in notable.iter().take(6) {
                                        log.line(format!(
                                            "  {} {:.1}{} ({}@{})",
                                            a.id,
                                            a.score,
                                            if a.kev { " [KEV]" } else { "" },
                                            a.package,
                                            a.version
                                        ));
                                    }
                                }
                                if let Some(block_msg) =
                                    should_block_deploy(&report, &radar_cfg.thresholds)
                                {
                                    let _ = state.db.save_radar_report(&report);
                                    bail!("{}", block_msg);
                                }
                                pre_rollout_radar = Some((radar_cfg, report));
                            }
                        } else {
                            log.line("Skipping pre-rollout Radar scan (--skip-radar).");
                        }

                        rollout_stack(&repo_path, &manifest, ov.as_deref(), &log).await?;

                        // Sync shared edge Caddy after rollout succeeds (preserving active maintenance mode)
                        if !matches!(manifest.ingress, IngressConfig::Off {}) {
                            log.section("Validating & reloading shared edge Caddy");
                            let maint_reason = state
                                .db
                                .get_project(&manifest.project.name)?
                                .filter(|r| r.maintenance_active)
                                .map(|r| {
                                    r.maintenance_reason
                                        .unwrap_or_else(|| "Security maintenance".into())
                                });
                            sync_project_site_with_maintenance(
                                &state.config,
                                &repo_path,
                                &manifest,
                                &env,
                                maint_reason.as_deref(),
                            )
                            .await?;
                        }

                        if let Some((radar_cfg, report)) = pre_rollout_radar {
                            let _ = process_radar_report(
                                &state,
                                &repo_path,
                                &manifest,
                                ov.as_deref(),
                                &radar_cfg,
                                report,
                                true,
                                Some(&log),
                            )
                            .await;
                        }

                        // Record the live commit & applied .env as soon as rollout + ingress succeed so
                        // `status` reflects production accurately even if a post-rollout deploy step fails.
                        let fp = stack_fingerprint(&env, &manifest);
                        state
                            .db
                            .set_applied_env_fingerprint(&manifest.project.name, &fp)?;
                        state.db.record_deployment(
                            &manifest.project.name,
                            "update",
                            from_sha.as_deref(),
                            &sha,
                            Some(log.job_id),
                            true,
                        )?;

                        // Run pending deploy steps
                        let ran_steps = match run_pending_steps(
                            &state.db,
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &log,
                        )
                        .await
                        {
                            Ok(n) => n,
                            Err(err) => {
                                bail!(
                                    "rollout succeeded (live at {}), but pending deploy steps failed: {:#} — fix the issue and run `berth-deploy steps {}` to retry without rebuilding",
                                    short_sha,
                                    err,
                                    manifest.project.name
                                );
                            }
                        };

                        prune_after_deploy(&log).await;

                        Ok(format!(
                            "deployed {} ({} pending step(s) executed)",
                            short_sha, ran_steps
                        ))
                    })?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartApply { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) = self.spawn_project_job(
                    project,
                    "apply".into(),
                    move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, issues) = berth_core::validate_repository(&repo_path)?;
                        if !issues.is_empty() {
                            bail!("manifest validation failed");
                        }
                        let mut env = load_project_env(&repo_path);
                        let initialized = state.storage_initialized(&manifest).await;
                        tidy_and_fill(&mut env, &manifest, initialized);
                        let errs = validate_env(&env, &manifest);
                        if !errs.is_empty() {
                            bail!(
                                ".env validation failed: {}",
                                errs.iter()
                                    .map(|e| format!("{} ({})", e.key, e.message))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                        }
                        atomic_write_secret_file(
                            &repo_path.join(".env"),
                            render_env_file(&env, &manifest).as_bytes(),
                        )?;

                        if !matches!(manifest.ingress, IngressConfig::Off {}) {
                            ensure_edge_caddy(&state.config).await?;
                        }
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        rollout_stack(&repo_path, &manifest, ov.as_deref(), &log).await?;

                        if !matches!(manifest.ingress, IngressConfig::Off {}) {
                            log.section("Updating shared edge Caddy site");
                            let maint_reason = state
                                .db
                                .get_project(&manifest.project.name)?
                                .filter(|r| r.maintenance_active)
                                .map(|r| {
                                    r.maintenance_reason
                                        .unwrap_or_else(|| "Security maintenance".into())
                                });
                            sync_project_site_with_maintenance(
                                &state.config,
                                &repo_path,
                                &manifest,
                                &env,
                                maint_reason.as_deref(),
                            )
                            .await?;
                        }
                        let fp = stack_fingerprint(&env, &manifest);
                        state
                            .db
                            .set_applied_env_fingerprint(&manifest.project.name, &fp)?;
                        Ok("applied .env and ingress configuration".into())
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartRollback {
                project,
                target_tag,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) = self.spawn_project_job(
                    project,
                    "rollback".into(),
                    move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        let tag = match target_tag {
                            Some(t) => t,
                            None => {
                                let tags = list_rollback_tags(
                                    &manifest.project.name,
                                    &manifest.deploy.rollout_service,
                                )
                                .await;
                                tags.get(1)
                                    .or_else(|| tags.first())
                                    .map(|t| t.tag.clone())
                                    .context("no previous rollback image tag available")?
                            }
                        };
                        rollback_to_tag(&repo_path, &manifest, ov.as_deref(), &tag, &log).await?;
                        let _ = state.db.record_deployment(
                            &manifest.project.name,
                            "rollback",
                            row.deployed_sha.as_deref(),
                            &tag,
                            Some(log.job_id),
                            false,
                        );
                        Ok(format!("rolled back to tag {}", tag))
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartBackup {
                project,
                include_volumes,
                upload_offsite,
            } => {
                let (job_id, p, a) = self
                    .start_backup_job(project, include_volumes, upload_offsite)
                    .await?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartRestore {
                project,
                backup_file,
                skip_pre_backup,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) = self.spawn_project_job(
                    project,
                    "restore".into(),
                    move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        restore_backup(
                            &state.config,
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &backup_file,
                            skip_pre_backup,
                            &log,
                        )
                        .await?;
                        Ok(format!("restored {}", backup_file))
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartVerify {
                project,
                backup_file,
            } => {
                let (job_id, p, a) = self.start_verify_job(project, backup_file).await?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartOffsiteTest { project } => {
                let target_name = project.clone().unwrap_or_else(|| "server".into());
                let (job_id, p, a) = self.spawn_project_job(
                    target_name,
                    "offsite-test".into(),
                    move |state, log| async move {
                        let cfg = if let Some(proj) = project {
                            let row = state
                                .db
                                .get_project(&proj)?
                                .with_context(|| format!("unknown project '{}'", proj))?;
                            let (manifest, _) =
                                berth_core::validate_repository(Path::new(&row.repo_path))?;
                            resolve_offsite(&manifest, &state.config).cloned()
                        } else {
                            state.config.defaults.offsite.clone()
                        };
                        let cfg = cfg.context("off-site S3 is not configured")?;
                        log.line(format!(
                            "Testing S3 bucket '{}' at {}...",
                            cfg.bucket, cfg.endpoint
                        ));
                        let s3 = S3Client::new(cfg)?;
                        s3.test_connection().await?;
                        Ok("S3 write/list/read/delete probe succeeded".into())
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartRecover {
                project,
                passphrase,
            } => {
                let target = project.clone().unwrap_or_else(|| "all".into());
                let (job_id, p, a) = self.spawn_project_job(
                    target,
                    "recover".into(),
                    move |state, log| async move {
                        let rows = match project {
                            Some(p) => vec![state
                                .db
                                .get_project(&p)?
                                .with_context(|| format!("unknown project '{}'", p))?],
                            None => state.db.list_projects()?,
                        };
                        for row in &rows {
                            let repo_path = PathBuf::from(&row.repo_path);
                            let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                            let ov = ensure_edge_override(&state.config, &manifest)?;
                            recover_project_from_offsite(
                                &state.config,
                                &repo_path,
                                &manifest,
                                ov.as_deref(),
                                &passphrase,
                                &log,
                            )
                            .await?;
                        }
                        Ok(format!(
                            "recovered {} project(s) from off-site S3",
                            rows.len()
                        ))
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartRunTask {
                project,
                task,
                args,
                flags,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let action_name = format!("task:{}", task);
                let (job_id, p, a) =
                    self.spawn_project_job(project, action_name, move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        run_task(
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &task,
                            &args,
                            &flags,
                            &log,
                        )
                        .await?;
                        Ok(format!("task '{}' completed", task))
                    })?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartRunSteps { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) = self.spawn_project_job(
                    project,
                    "steps".into(),
                    move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        let n = run_pending_steps(
                            &state.db,
                            &repo_path,
                            &manifest,
                            ov.as_deref(),
                            &log,
                        )
                        .await?;
                        Ok(format!("executed {} pending deploy step(s)", n))
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartCertInstall {
                project,
                source_dir,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) =
                    self.spawn_project_job(project, "cert".into(), move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let env = load_project_env(&repo_path);
                        let required_domains: Vec<String> = match &manifest.ingress {
                            IngressConfig::Caddy { domains, .. } => domains
                                .iter()
                                .filter_map(|k| env.get(k).cloned())
                                .filter(|s| !s.is_empty())
                                .collect(),
                            _ => Vec::new(),
                        };
                        let dest = state
                            .config
                            .caddy_dir()
                            .join("certs")
                            .join(&manifest.project.name);
                        let summary = install_certificates(
                            Path::new(&source_dir),
                            &dest,
                            &required_domains,
                            &log,
                        )
                        .await?;
                        if is_edge_caddy_running(&state.config).await {
                            let _ = reload_edge_caddy(&state.config).await;
                        }
                        Ok(format!(
                            "installed cert ({} days remaining)",
                            summary.days_remaining
                        ))
                    })?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StartPgweb {
                project,
                ttl_minutes,
                no_backup,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (job_id, p, a) = self.spawn_project_job(
                    project,
                    "pgweb".into(),
                    move |state, log| async move {
                        let repo_path = PathBuf::from(&row.repo_path);
                        let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                        let ov = ensure_edge_override(&state.config, &manifest)?;
                        state
                            .pgweb
                            .open(
                                &state.config,
                                &repo_path,
                                &manifest,
                                ov.as_deref(),
                                ttl_minutes.unwrap_or(60),
                                no_backup,
                                &log,
                            )
                            .await
                    },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::StopPgweb { project } => {
                self.pgweb.close(&project).await?;
                Ok(RpcResponse::Ok {
                    message: format!("Closed pgweb for '{}'", project),
                })
            }
            RpcRequest::StartRadarScan {
                project,
                push_webhook,
            } => {
                let (job_id, p, a) = self.start_radar_scan_job(project, push_webhook).await?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::GetRadarStatus { project } => {
                let reports = self.collect_radar_reports(project.as_deref())?;
                Ok(RpcResponse::RadarStatus(reports))
            }
            RpcRequest::SetMaintenance {
                project,
                enabled,
                reason,
            } => {
                self.set_project_maintenance(&project, enabled, reason)
                    .await?;
                Ok(RpcResponse::Ok {
                    message: if enabled {
                        format!("Enabled Caddy 503 maintenance for '{}'", project)
                    } else {
                        format!(
                            "Disabled Caddy 503 maintenance for '{}' (live traffic restored)",
                            project
                        )
                    },
                })
            }
            RpcRequest::CancelMaintenanceGrace { project } => {
                let cancelled = self.cancel_maintenance_grace(&project).await;
                Ok(RpcResponse::Ok {
                    message: if cancelled {
                        format!("Cancelled KEV maintenance countdown for '{}'", project)
                    } else {
                        format!("No active KEV maintenance countdown for '{}'", project)
                    },
                })
            }
            RpcRequest::StartRadarUi { ttl_minutes } => {
                let info = self
                    .radar_ui
                    .start(self.clone(), ttl_minutes.unwrap_or(60))
                    .await?;
                Ok(RpcResponse::RadarUiStatus(Some(info)))
            }
            RpcRequest::StopRadarUi => {
                let stopped = self.radar_ui.stop();
                Ok(RpcResponse::Ok {
                    message: if stopped {
                        "Stopped ephemeral Radar Web UI".into()
                    } else {
                        "Radar Web UI is not running".into()
                    },
                })
            }
            RpcRequest::GetRadarUiStatus => Ok(RpcResponse::RadarUiStatus(self.radar_ui.status())),
            RpcRequest::StartSelfUpdate => {
                let (job_id, p, a) = self.spawn_project_job(
                    "server".into(),
                    "self-update".into(),
                    move |_state, log| async move { perform_self_update(&log).await },
                )?;
                Ok(RpcResponse::JobStarted {
                    job_id,
                    project: p,
                    action: a,
                })
            }
            RpcRequest::ReloadEdgeCaddy => {
                ensure_edge_caddy(&self.config).await?;
                reload_edge_caddy(&self.config).await?;
                Ok(RpcResponse::Ok {
                    message: "Shared edge Caddy reloaded".into(),
                })
            }
            RpcRequest::GetEnv { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let repo_path = PathBuf::from(&row.repo_path);
                let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                let mut values = load_project_env(&repo_path);
                let initialized = self.storage_initialized(&manifest).await;
                tidy_and_fill(&mut values, &manifest, initialized);
                let errs: BTreeMap<String, String> = validate_env(&values, &manifest)
                    .into_iter()
                    .map(|e| (e.key, e.message))
                    .collect();

                let mut fields = Vec::new();
                for (key, spec) in &manifest.env {
                    let val = values.get(key).cloned().unwrap_or_default();
                    let locked = spec.immutable_after_init && initialized && !val.is_empty();
                    fields.push(EnvFieldView {
                        key: key.clone(),
                        value: val,
                        kind: spec.kind,
                        scope: spec.scope,
                        group: spec.group.clone(),
                        description: spec.description.clone(),
                        default: spec.default.clone(),
                        values: spec.values.clone(),
                        bytes: spec.bytes,
                        immutable_after_init: spec.immutable_after_init,
                        sensitive: is_sensitive(key, Some(spec)),
                        locked,
                        error: errs.get(key).cloned(),
                    });
                }
                fields.sort_by(|a, b| a.group.cmp(&b.group).then(a.key.cmp(&b.key)));

                let custom_values: BTreeMap<String, String> = values
                    .into_iter()
                    .filter(|(k, _)| !manifest.env.contains_key(k))
                    .collect();

                let fp = stack_fingerprint(&load_project_env(&repo_path), &manifest);
                let apply_needed = row.applied_env_fingerprint.as_deref() != Some(fp.as_str());

                Ok(RpcResponse::EnvSnapshot(EnvSnapshot {
                    project,
                    storage_initialized: initialized,
                    apply_needed,
                    fields,
                    custom_values,
                }))
            }
            RpcRequest::DiffEnv {
                project,
                mut values,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let repo_path = PathBuf::from(&row.repo_path);
                let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                let old = load_project_env(&repo_path);
                let initialized = self.storage_initialized(&manifest).await;
                tidy_and_fill(&mut values, &manifest, initialized);
                let diff = diff_env(&old, &values, &manifest);
                let errors = validate_env(&values, &manifest);
                Ok(RpcResponse::EnvDiff { diff, errors })
            }
            RpcRequest::SaveEnv {
                project,
                mut values,
            } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let repo_path = PathBuf::from(&row.repo_path);
                let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                let old = load_project_env(&repo_path);
                let initialized = self.storage_initialized(&manifest).await;

                // Protect immutable_after_init secrets from accidental modification once DB volume exists
                if initialized {
                    for (k, spec) in &manifest.env {
                        if spec.immutable_after_init {
                            if let (Some(ov), Some(nv)) = (old.get(k), values.get(k)) {
                                if !ov.is_empty() && ov != nv {
                                    bail!(
                                        "'{}' is marked immutableAfterInit and cannot be changed after storage is initialized",
                                        k
                                    );
                                }
                            }
                        }
                    }
                }

                tidy_and_fill(&mut values, &manifest, initialized);
                let diff = diff_env(&old, &values, &manifest);
                let rendered = render_env_file(&values, &manifest);
                atomic_write_secret_file(&repo_path.join(".env"), rendered.as_bytes())?;

                let fp = stack_fingerprint(&values, &manifest);
                let apply_needed = row.applied_env_fingerprint.as_deref() != Some(fp.as_str());
                Ok(RpcResponse::EnvSaved { apply_needed, diff })
            }
            RpcRequest::ListJobs { project, limit } => {
                let jobs = self.db.list_jobs(project.as_deref(), limit)?;
                Ok(RpcResponse::Jobs(jobs))
            }
            RpcRequest::GetJobLog { job_id } => {
                let job = self
                    .db
                    .get_job(job_id)?
                    .with_context(|| format!("job #{} not found", job_id))?;
                let lines = match self.logs.snapshot_job_lines(job_id) {
                    Some(buf) => buf,
                    None => read_log_file(Path::new(&job.log_path))?,
                };
                Ok(RpcResponse::JobLog { job, lines })
            }
            RpcRequest::ListRollbackTags { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (manifest, _) = berth_core::validate_repository(Path::new(&row.repo_path))?;
                let tags =
                    list_rollback_tags(&manifest.project.name, &manifest.deploy.rollout_service)
                        .await;
                Ok(RpcResponse::RollbackTags(tags))
            }
            RpcRequest::ListBackups { project } => {
                let _ = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                Ok(RpcResponse::Backups(list_local_backups(
                    &self.config,
                    &project,
                )))
            }
            RpcRequest::ListTasks { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let (manifest, _) = berth_core::validate_repository(Path::new(&row.repo_path))?;
                let tasks = manifest
                    .tasks
                    .iter()
                    .map(|(name, t)| TaskSummary {
                        name: name.clone(),
                        description: t.description.clone(),
                        allow_in_steps: t.allow_in_steps,
                        args: t.args.iter().map(|a| a.name.clone()).collect(),
                        flags: t.flags.keys().cloned().collect(),
                    })
                    .collect();
                Ok(RpcResponse::Tasks(tasks))
            }
            RpcRequest::ListSteps { project } => {
                let row = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let repo_path = PathBuf::from(&row.repo_path);
                let (manifest, _) = berth_core::validate_repository(&repo_path)?;
                let ov = ensure_edge_override(&self.config, &manifest)?;
                let steps =
                    list_steps_status(&self.db, &repo_path, &manifest, ov.as_deref()).await?;
                Ok(RpcResponse::Steps(steps))
            }
            RpcRequest::ListDeployments { project, limit } => {
                let _ = self
                    .db
                    .get_project(&project)?
                    .with_context(|| format!("unknown project '{}'", project))?;
                let deployments = self.db.list_deployments(&project, limit)?;
                Ok(RpcResponse::Deployments(deployments))
            }
            RpcRequest::SubscribeJob { .. } | RpcRequest::SubscribeEvents => Ok(RpcResponse::Ok {
                message: "subscribed".into(),
            }),
        }
    }

    async fn build_update_plan(
        &self,
        project: &str,
        target_ref: Option<String>,
    ) -> Result<UpdatePlan> {
        let row = self
            .db
            .get_project(project)?
            .with_context(|| format!("unknown project '{}'", project))?;
        let repo_path = PathBuf::from(&row.repo_path);
        let ssh_key = row.deploy_key_path.as_deref().map(Path::new);

        git::fetch_branch(&repo_path, &row.branch, ssh_key).await?;

        let current_full = git::current_sha(&repo_path).await?;
        let current_short = git::current_short_sha(&repo_path).await?;
        let remote_ref = format!("origin/{}", row.branch);
        let target_label = target_ref.clone().unwrap_or_else(|| remote_ref.clone());
        let (target_full, target_short) = git::resolve_rev(&repo_path, &target_label).await?;
        let (remote_full, _) = git::resolve_rev(&repo_path, &remote_ref).await?;

        let mut warnings = Vec::new();
        if git::is_dirty(&repo_path).await.unwrap_or(false) {
            warnings.push(format!(
                "working tree at {} has uncommitted changes",
                repo_path.display()
            ));
        }
        if target_ref.is_some()
            && !git::is_ancestor(&repo_path, &target_full, &remote_full)
                .await
                .unwrap_or(false)
        {
            warnings.push(format!(
                "target '{}' ({}) is not on branch '{}'",
                target_label, target_short, remote_ref
            ));
        }
        if !git::is_ancestor(&repo_path, &current_full, &target_full)
            .await
            .unwrap_or(false)
        {
            warnings.push(format!(
                "target {} is not ahead of current HEAD {} (fast-forward update will refuse)",
                target_short, current_short
            ));
        }

        // Base commit for diffing: last deployed SHA if valid in git, otherwise None (first deploy)
        let base_full = match row.deployed_sha.as_deref() {
            Some(sha) => git::resolve_rev(&repo_path, sha).await.ok().map(|(f, _)| f),
            None => None,
        };
        let deployed_short = row
            .deployed_sha
            .as_deref()
            .map(|s| s.chars().take(7).collect::<String>());

        let commits = git::commits_in_range(&repo_path, base_full.as_deref(), &target_full).await?;
        let changed_files =
            git::changed_files_in_range(&repo_path, base_full.as_deref(), &target_full).await?;

        let current_manifest = berth_core::validate_repository(&repo_path)
            .ok()
            .map(|(m, _)| m);
        let target_manifest_raw = git::show_file_at_ref(&repo_path, &target_full, "deploy.jsonc")
            .await?
            .context("target commit does not contain deploy.jsonc")?;
        let target_manifest: Manifest = parse_jsonc(&target_manifest_raw)
            .context("target commit deploy.jsonc failed to parse")?;
        let manifest_issues = target_manifest.validate(None);
        for issue in &manifest_issues {
            warnings.push(format!("target deploy.jsonc: {}", issue));
        }

        let compose_file = &target_manifest.project.compose_file;
        let caddy_tmpl = match &target_manifest.ingress {
            IngressConfig::Caddy { caddy_template, .. } => Some(caddy_template.as_str()),
            _ => None,
        };

        let migrations_changed = changed_files.iter().any(|f| {
            f.starts_with("drizzle/")
                || f.starts_with("migrations/")
                || f.starts_with("prisma/migrations/")
                || (f.contains("migration") && f.ends_with(".sql"))
        });
        let compose_changed = changed_files.iter().any(|f| {
            f == compose_file
                || f.ends_with("Dockerfile")
                || f.starts_with("Dockerfile.")
                || f.contains("/Dockerfile")
        });
        let caddy_changed = changed_files
            .iter()
            .any(|f| caddy_tmpl.map(|t| f == t).unwrap_or(false) || f.contains("Caddyfile"));
        let manifest_changed = changed_files.iter().any(|f| f == "deploy.jsonc");

        // Compare .env against target manifest
        let initialized = self.storage_initialized(&target_manifest).await;
        let mut simulated_env = load_project_env(&repo_path);
        tidy_and_fill(&mut simulated_env, &target_manifest, initialized);
        let env_validation_errors = validate_env(&simulated_env, &target_manifest);

        let mut env_changes = Vec::new();
        if let Some(cur_m) = &current_manifest {
            for (k, spec) in &target_manifest.env {
                if !cur_m.env.contains_key(k) {
                    env_changes.push(PlannedEnvChange {
                        key: k.clone(),
                        change: "added".into(),
                        description: spec.description.clone(),
                    });
                }
            }
            for (k, spec) in &cur_m.env {
                if !target_manifest.env.contains_key(k) {
                    env_changes.push(PlannedEnvChange {
                        key: k.clone(),
                        change: "removed".into(),
                        description: spec.description.clone(),
                    });
                }
            }
        }
        for err in &env_validation_errors {
            if !env_changes.iter().any(|c| c.key == err.key) {
                env_changes.push(PlannedEnvChange {
                    key: err.key.clone(),
                    change: "missing_required".into(),
                    description: Some(err.message.clone()),
                });
            }
        }
        if !env_validation_errors.is_empty() {
            warnings.push(format!(
                "{} .env validation error(s) — fix in .env editor before deploying",
                env_validation_errors.len()
            ));
        }

        // Discover pending deploy/steps/*.jsonc at target commit
        let applied = if let Some(cur_m) = &current_manifest {
            let ov = ensure_edge_override(&self.config, cur_m).ok().flatten();
            if let Some(problem) =
                check_pg_ledger_schema(&repo_path, &target_manifest, ov.as_deref()).await
            {
                let suffix = if migrations_changed {
                    " (incoming migrations may fix this before steps run)"
                } else {
                    " — align the deploy_step table before running deploy steps"
                };
                warnings.push(format!(
                    "Postgres deploy_step ledger: {}{}",
                    problem, suffix
                ));
            }
            read_applied_steps(&self.db, &repo_path, cur_m, ov.as_deref()).await
        } else {
            BTreeMap::new()
        };

        let mut step_paths = git::list_dir_at_ref(&repo_path, &target_full, "deploy/steps").await?;
        step_paths.sort();
        let mut pending_steps = Vec::new();
        for rel in step_paths {
            let Some(name) = Path::new(&rel).file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !name.ends_with(".jsonc") {
                continue;
            }
            if applied.contains_key(name) {
                continue;
            }
            let Some(raw) = git::show_file_at_ref(&repo_path, &target_full, &rel).await? else {
                continue;
            };
            match parse_jsonc::<StepFile>(&raw) {
                Ok(step) => {
                    let has_replace_flag = step.run.iter().any(|inv| {
                        inv.flags
                            .get("replace")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    });
                    let tasks = step.run.iter().map(|inv| inv.task.clone()).collect();
                    pending_steps.push(PlannedStep {
                        name: name.to_string(),
                        description: step.description,
                        has_replace_flag,
                        tasks,
                    });
                }
                Err(e) => {
                    warnings.push(format!("step '{}' failed to parse: {}", name, e));
                }
            }
        }
        if pending_steps.iter().any(|s| s.has_replace_flag) {
            warnings.push(
                "one or more pending deploy steps use replace=true and may overwrite existing data"
                    .into(),
            );
        }

        Ok(UpdatePlan {
            project: row.name,
            branch: row.branch,
            deployed_sha: deployed_short,
            current_sha: current_short,
            target_sha: target_short,
            target_ref: target_label,
            commits,
            changed_files,
            migrations_changed,
            compose_changed,
            caddy_changed,
            manifest_changed,
            env_changes,
            env_validation_errors,
            pending_steps,
            warnings,
        })
    }
}

/// Start the Unix domain socket daemon server and background cron/monitor loops.
pub async fn run_daemon(config: ServerConfig) -> Result<()> {
    let sock_path = config.socket_path.clone();
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }

    let state = DaemonState::new(config)?;
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind Unix socket {}", sock_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660));
    }

    spawn_background_loops(state.clone());
    info!("berth-deploy daemon listening on {}", sock_path.display());

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let st = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, st).await {
                                warn!("client connection ended: {}", e);
                            }
                        });
                    }
                    Err(e) => error!("socket accept error: {}", e),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down berth-deploy daemon...");
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

async fn handle_client(stream: UnixStream, state: DaemonState) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<ServerFrame>();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            match serde_json::to_string(&frame) {
                Ok(mut line) => {
                    line.push('\n');
                    if write_half.write_all(line.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    error!("failed to serialize ServerFrame: {}", e);
                }
            }
        }
    });

    let mut lines = BufReader::new(read_half).lines();
    let mut event_tasks = Vec::new();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let frame: ClientFrame = match serde_json::from_str(trimmed) {
            Ok(f) => f,
            Err(e) => {
                let _ = tx.send(ServerFrame::Response {
                    id: 0,
                    result: Err(format!("invalid RPC JSON: {}", e)),
                });
                continue;
            }
        };

        match frame.request {
            RpcRequest::SubscribeJob { job_id } => {
                // First replay existing buffered or file lines, then stream live lines until JobFinished
                let replay = match state.logs.snapshot_job_lines(job_id) {
                    Some(buf) => buf,
                    None => state
                        .db
                        .get_job(job_id)
                        .ok()
                        .flatten()
                        .and_then(|j| read_log_file(Path::new(&j.log_path)).ok())
                        .unwrap_or_default(),
                };
                let job_meta = state.db.get_job(job_id).ok().flatten();
                let proj_name = job_meta
                    .as_ref()
                    .map(|j| j.project.clone())
                    .unwrap_or_default();

                let _ = tx.send(ServerFrame::Response {
                    id: frame.id,
                    result: Ok(RpcResponse::Ok {
                        message: format!("subscribed to job #{}", job_id),
                    }),
                });

                for l in replay {
                    let _ = tx.send(ServerFrame::Event(RpcEvent::JobLogLine {
                        job_id,
                        project: proj_name.clone(),
                        line: l,
                    }));
                }

                if let Some(j) = job_meta {
                    if j.status != JobStatus::Running {
                        let _ = tx.send(ServerFrame::Event(RpcEvent::JobFinished {
                            job_id,
                            project: j.project,
                            status: j.status,
                            summary: j.summary,
                        }));
                        continue;
                    }
                }

                let mut sub = state.logs.subscribe();
                let tx_ev = tx.clone();
                event_tasks.push(tokio::spawn(async move {
                    while let Ok(ev) = sub.recv().await {
                        match &ev {
                            RpcEvent::JobLogLine { job_id: jid, .. } if *jid == job_id => {
                                if tx_ev.send(ServerFrame::Event(ev)).is_err() {
                                    break;
                                }
                            }
                            RpcEvent::JobFinished { job_id: jid, .. } if *jid == job_id => {
                                let _ = tx_ev.send(ServerFrame::Event(ev));
                                break;
                            }
                            _ => {}
                        }
                    }
                }));
            }
            RpcRequest::SubscribeEvents => {
                let _ = tx.send(ServerFrame::Response {
                    id: frame.id,
                    result: Ok(RpcResponse::Ok {
                        message: "subscribed to daemon events".into(),
                    }),
                });
                let mut sub = state.logs.subscribe();
                let tx_ev = tx.clone();
                event_tasks.push(tokio::spawn(async move {
                    while let Ok(ev) = sub.recv().await {
                        if tx_ev.send(ServerFrame::Event(ev)).is_err() {
                            break;
                        }
                    }
                }));
            }
            other => {
                let resp = state
                    .handle_request(other)
                    .await
                    .map_err(|e| format!("{:#}", e));
                let _ = tx.send(ServerFrame::Response {
                    id: frame.id,
                    result: resp,
                });
            }
        }
    }

    for t in event_tasks {
        t.abort();
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

fn derive_slug_from_url(url: &str) -> String {
    let raw = url
        .trim()
        .trim_end_matches('/')
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("project")
        .trim_end_matches(".git");
    let slug: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "project".into()
    } else {
        trimmed
    }
}
