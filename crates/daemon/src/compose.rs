use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use berth_core::caddy_template::generate_edge_override_yaml;
use berth_core::manifest::Manifest;
use berth_core::rpc::{RollbackTagInfo, ServiceStatus};
use berth_core::server_config::ServerConfig;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::logs::JobLogWriter;

/// Ensure `<data_dir>/overrides/<project>.override.yaml` matches `manifest.ingress` and return its path if enabled.
pub fn ensure_edge_override(config: &ServerConfig, manifest: &Manifest) -> Result<Option<PathBuf>> {
    let dir = config.data_dir.join("overrides");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.override.yaml", manifest.project.name));
    match generate_edge_override_yaml(manifest, &config.edge_network) {
        Some(yaml) => {
            std::fs::write(&path, yaml)?;
            Ok(Some(path))
        }
        None => {
            if path.is_file() {
                let _ = std::fs::remove_file(&path);
            }
            Ok(None)
        }
    }
}

/// Build a base `docker compose` command wired to the project name, compose file, and optional edge override.
pub fn compose_cmd(repo_path: &Path, manifest: &Manifest, override_path: Option<&Path>) -> Command {
    let mut cmd = Command::new("docker");
    cmd.arg("compose")
        .arg("-p")
        .arg(&manifest.project.name)
        .arg("-f")
        .arg(repo_path.join(&manifest.project.compose_file));
    if let Some(ov) = override_path {
        cmd.arg("-f").arg(ov);
    }
    let env_path = repo_path.join(".env");
    if env_path.is_file() {
        cmd.arg("--env-file").arg(env_path);
    }
    cmd.stdin(Stdio::null());
    cmd.current_dir(repo_path);
    cmd
}

/// Execute a command while streaming merged stdout/stderr line-by-line into `JobLogWriter`.
pub async fn run_streaming(cmd: &mut Command, log: &JobLogWriter) -> Result<Vec<String>> {
    run_streaming_with_stdin(cmd, None, log).await
}

/// Execute a command with optional stdin payload while streaming merged stdout/stderr into `JobLogWriter`.
pub async fn run_streaming_with_stdin(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    log: &JobLogWriter,
) -> Result<Vec<String>> {
    use tokio::io::AsyncWriteExt;

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().context("failed to spawn subprocess")?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).await?;
        }
    }

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let log_out = log.clone();
    let t_out = tokio::spawn(async move {
        let mut lines = Vec::new();
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            log_out.line(&line);
            lines.push(line);
        }
        lines
    });

    let log_err = log.clone();
    let t_err = tokio::spawn(async move {
        let mut lines = Vec::new();
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            log_err.line(&line);
            lines.push(line);
        }
        lines
    });

    let status = child.wait().await?;
    let mut all = t_out.await.unwrap_or_default();
    all.extend(t_err.await.unwrap_or_default());

    if !status.success() {
        diagnose_failure(&all, log);
        bail!("command exited with status {}", status);
    }
    Ok(all)
}

fn diagnose_failure(lines: &[String], log: &JobLogWriter) {
    let joined = lines.join("\n").to_ascii_lowercase();
    if joined.contains("no space left on device") {
        log.line("HINT: Disk is full! Run `docker system df` or prune unused images/logs.");
    }
    if joined.contains("registry.npmjs.org")
        || joined.contains("proxy.golang.org")
        || joined.contains("etimedout")
        || joined.contains("econnreset")
    {
        log.line("HINT: Upstream package registry looks unreachable or throttled. Consider setting NPM_REGISTRY / GOPROXY mirror env vars.");
    }
}

/// Check if a project's named Docker volume (`<project>_<vol>`) already exists.
pub async fn volume_exists(project: &str, logical_volume: &str) -> bool {
    let full = format!("{}_{}", project, logical_volume);
    Command::new("docker")
        .args(["volume", "inspect", &full])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Validate Compose syntax using `docker compose config --quiet`.
pub async fn validate_compose_config(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Result<()> {
    let out = compose_cmd(repo_path, manifest, override_path)
        .args(["config", "--quiet"])
        .output()
        .await
        .context("failed to run docker compose config")?;
    if !out.status.success() {
        bail!(
            "docker compose config failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Query running/stopped service status via `docker compose ps --all --format json`.
pub async fn service_statuses(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Vec<ServiceStatus> {
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(15),
        compose_cmd(repo_path, manifest, override_path)
            .args(["ps", "--all", "--format", "json"])
            .output(),
    )
    .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut results = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(s) = parse_ps_item(item) {
                        results.push(s);
                    }
                }
            } else if let Some(s) = parse_ps_item(&val) {
                results.push(s);
            }
        }
    }
    results
}

fn parse_ps_item(v: &serde_json::Value) -> Option<ServiceStatus> {
    let name = v.get("Service")?.as_str()?.to_string();
    let state = v
        .get("State")
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();
    let health = v
        .get("Health")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Some(ServiceStatus {
        name,
        state,
        health,
    })
}

/// List container IDs for a given Compose service.
pub async fn service_container_ids(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    service: &str,
) -> Result<Vec<String>> {
    let out = compose_cmd(repo_path, manifest, override_path)
        .args(["ps", "-q", service])
        .output()
        .await?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

async fn inspect_container_health(container_id: &str) -> (String, String) {
    let Ok(out) = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            container_id,
        ])
        .output()
        .await
    else {
        return ("unknown".into(), "none".into());
    };
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let Some((st, hl)) = s.split_once('|') else {
        return ("unknown".into(), "none".into());
    };
    (st.to_string(), hl.to_string())
}

async fn wait_container_ready(
    container_id: &str,
    timeout_secs: u64,
    log: &JobLogWriter,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(10));
    loop {
        let (state, health) = inspect_container_health(container_id).await;
        if health == "healthy" || (health == "none" && state == "running") {
            log.line(format!(
                "Container {} is ready (state={}, health={})",
                &container_id[..container_id.len().min(12)],
                state,
                health
            ));
            return Ok(());
        }
        if state == "exited" || state == "dead" || health == "unhealthy" {
            // Print last 30 lines of container logs for immediate debugging.
            if let Ok(logs) = Command::new("docker")
                .args(["logs", "--tail", "30", container_id])
                .output()
                .await
            {
                log.line("--- Last 30 lines of failed container ---");
                log.line(String::from_utf8_lossy(&logs.stdout));
                log.line(String::from_utf8_lossy(&logs.stderr));
            }
            bail!(
                "new container {} failed readiness (state={}, health={})",
                &container_id[..container_id.len().min(12)],
                state,
                health
            );
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {}s waiting for container {} (state={}, health={})",
                timeout_secs,
                &container_id[..container_id.len().min(12)],
                state,
                health
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Resolve the active image name built/used by `rolloutService`.
async fn resolve_rollout_image_name(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> String {
    if let Ok(out) = compose_cmd(repo_path, manifest, override_path)
        .args(["config", "--images"])
        .output()
        .await
    {
        if out.status.success() {
            let expected_suffix = format!("-{}", manifest.deploy.rollout_service);
            let expected_exact = format!(
                "{}-{}",
                manifest.project.name, manifest.deploy.rollout_service
            );
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if t == expected_exact || t.ends_with(&expected_suffix) {
                    return t.to_string();
                }
            }
        }
    }
    format!(
        "{}-{}",
        manifest.project.name, manifest.deploy.rollout_service
    )
}

fn rollback_repo_name(project: &str, service: &str) -> String {
    format!("berth-rollback/{}/{}", project, service)
}

/// Tag the newly built rollout image with `<short_sha>` and prune older rollback tags beyond `keep_images`.
pub async fn tag_and_prune_rollback_images(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    short_sha: &str,
    log: &JobLogWriter,
) -> Result<()> {
    let base_img = resolve_rollout_image_name(repo_path, manifest, override_path).await;
    let rollback_repo =
        rollback_repo_name(&manifest.project.name, &manifest.deploy.rollout_service);
    let tagged = format!("{}:{}", rollback_repo, short_sha);

    let out = Command::new("docker")
        .args(["tag", &base_img, &tagged])
        .output()
        .await?;
    if out.status.success() {
        log.line(format!("Tagged rollback snapshot: {}", tagged));
    }

    // Prune older tags keeping newest `keep_images`
    let tags = list_rollback_tags(&manifest.project.name, &manifest.deploy.rollout_service).await;
    if tags.len() > manifest.deploy.keep_images {
        for old in &tags[manifest.deploy.keep_images..] {
            let _ = Command::new("docker")
                .args(["rmi", &old.image])
                .output()
                .await;
        }
    }
    Ok(())
}

pub async fn list_rollback_tags(project: &str, service: &str) -> Vec<RollbackTagInfo> {
    let repo = rollback_repo_name(project, service);
    let Ok(out) = Command::new("docker")
        .args([
            "images",
            &repo,
            "--format",
            "{{.Tag}}|{{.Repository}}:{{.Tag}}|{{.CreatedAt}}",
        ])
        .output()
        .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let mut parts = line.splitn(3, '|');
            let tag = parts.next()?.trim().to_string();
            let image = parts.next()?.trim().to_string();
            let created = parts.next()?.trim().to_string();
            if tag.is_empty() || tag == "<none>" {
                return None;
            }
            Some(RollbackTagInfo {
                tag,
                image,
                created,
                current: i == 0,
            })
        })
        .collect()
}

/// List non-profile Compose services defined in `compose.prod.yaml`.
async fn list_default_services(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Vec<String> {
    let Ok(out) = compose_cmd(repo_path, manifest, override_path)
        .args(["config", "--services"])
        .output()
        .await
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Build images with `buildEnv` interpolation (`{{git.shortSha}}`, `{{git.sha}}`).
pub async fn build_images(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    sha: &str,
    short_sha: &str,
    no_cache: bool,
    log: &JobLogWriter,
) -> Result<()> {
    log.section("Building images");
    let mut cmd = compose_cmd(repo_path, manifest, override_path);
    cmd.arg("build");
    if no_cache {
        cmd.arg("--no-cache");
    }
    for (k, v) in &manifest.deploy.build_env {
        let rendered = v
            .replace("{{git.shortSha}}", short_sha)
            .replace("{{git.sha}}", sha);
        cmd.env(k, rendered);
    }
    run_streaming(&mut cmd, log).await?;
    Ok(())
}

/// Execute zero-downtime rollout when `rolloutService` is currently healthy, or clean `up -d` otherwise.
pub async fn rollout_stack(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    log: &JobLogWriter,
) -> Result<()> {
    let rollout_svc = &manifest.deploy.rollout_service;
    let pre_start_set: BTreeSet<&str> = manifest
        .deploy
        .pre_start_jobs
        .iter()
        .map(String::as_str)
        .collect();

    let all_services = list_default_services(repo_path, manifest, override_path).await;
    let other_services: Vec<String> = all_services
        .into_iter()
        .filter(|s| s != rollout_svc && !pre_start_set.contains(s.as_str()))
        .collect();

    // 1. Ensure supporting services (DB, storage, etc.) are up first.
    if !other_services.is_empty() {
        log.section("Updating supporting services");
        let mut cmd = compose_cmd(repo_path, manifest, override_path);
        cmd.args(["up", "-d", "--no-deps", "--remove-orphans"]);
        for svc in &other_services {
            cmd.arg(svc);
        }
        run_streaming(&mut cmd, log).await?;
    }

    // 2. Run preStartJobs (e.g. migrate, storage-init).
    for job in &manifest.deploy.pre_start_jobs {
        log.section(&format!("Running pre-start job: {}", job));
        let mut cmd = compose_cmd(repo_path, manifest, override_path);
        cmd.args(["run", "--rm", job]);
        run_streaming(&mut cmd, log).await?;
    }

    // 3. Check if existing rollout_service container(s) are healthy for zero-downtime swap.
    let old_ids = service_container_ids(repo_path, manifest, override_path, rollout_svc).await?;
    let mut any_healthy = false;
    for id in &old_ids {
        let (st, hl) = inspect_container_health(id).await;
        if hl == "healthy" || (hl == "none" && st == "running") {
            any_healthy = true;
        }
    }

    if !old_ids.is_empty() && any_healthy {
        log.section(&format!("Zero-downtime rollout for '{}'", rollout_svc));
        let scale_target = format!("{}={}", rollout_svc, old_ids.len() + 1);
        let mut scale_cmd = compose_cmd(repo_path, manifest, override_path);
        scale_cmd.args([
            "up",
            "-d",
            "--no-deps",
            "--no-recreate",
            "--scale",
            &scale_target,
            rollout_svc,
        ]);
        run_streaming(&mut scale_cmd, log).await?;

        let after_ids =
            service_container_ids(repo_path, manifest, override_path, rollout_svc).await?;
        let old_set: BTreeSet<&str> = old_ids.iter().map(String::as_str).collect();
        let new_ids: Vec<String> = after_ids
            .into_iter()
            .filter(|id| !old_set.contains(id.as_str()))
            .collect();

        if new_ids.is_empty() {
            // Compose decided nothing changed -> recreate directly to pick up new image/env.
            let mut up_cmd = compose_cmd(repo_path, manifest, override_path);
            up_cmd.args(["up", "-d", "--no-deps", "--force-recreate", rollout_svc]);
            run_streaming(&mut up_cmd, log).await?;
        } else {
            for new_id in &new_ids {
                if let Err(err) =
                    wait_container_ready(new_id, manifest.deploy.health_timeout_secs, log).await
                {
                    log.line(format!(
                        "Rolling back failed container {} (old instance stays live)",
                        &new_id[..new_id.len().min(12)]
                    ));
                    let _ = Command::new("docker")
                        .args(["rm", "-f", new_id])
                        .output()
                        .await;
                    return Err(err);
                }
            }
            // Swap complete — stop and remove old container(s).
            for old_id in &old_ids {
                log.line(format!(
                    "Draining old container {}",
                    &old_id[..old_id.len().min(12)]
                ));
                let _ = Command::new("docker").args(["stop", old_id]).output().await;
                let _ = Command::new("docker").args(["rm", old_id]).output().await;
            }
        }
    } else {
        log.section(&format!("Starting '{}'", rollout_svc));
        let mut up_cmd = compose_cmd(repo_path, manifest, override_path);
        up_cmd.args(["up", "-d", "--no-deps", "--remove-orphans", rollout_svc]);
        run_streaming(&mut up_cmd, log).await?;
        let ids = service_container_ids(repo_path, manifest, override_path, rollout_svc).await?;
        for id in &ids {
            wait_container_ready(id, manifest.deploy.health_timeout_secs, log).await?;
        }
    }

    Ok(())
}

/// Retag a saved rollback image back onto the active service image and execute zero-downtime swap.
pub async fn rollback_to_tag(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    target_tag: &str,
    log: &JobLogWriter,
) -> Result<()> {
    let rollback_repo =
        rollback_repo_name(&manifest.project.name, &manifest.deploy.rollout_service);
    let src_img = format!("{}:{}", rollback_repo, target_tag);
    let dst_img = resolve_rollout_image_name(repo_path, manifest, override_path).await;

    log.section(&format!("Rolling back to {}", src_img));
    let out = Command::new("docker")
        .args(["tag", &src_img, &dst_img])
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "rollback image '{}' not found locally: {}",
            src_img,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    // Force-recreate via zero-downtime swap by scaling +1 with new image
    rollout_stack(repo_path, manifest, override_path, log).await
}

/// Prune dangling images and keep Docker build cache bounded (3GB).
pub async fn prune_after_deploy(log: &JobLogWriter) {
    log.line("Pruning dangling images and build cache (>3GB)...");
    let _ = Command::new("docker")
        .args(["image", "prune", "-f"])
        .output()
        .await;
    let _ = Command::new("docker")
        .args(["builder", "prune", "-f", "--keep-storage", "3GB"])
        .output()
        .await;
}

/// Tear down a project's Compose stack.
pub async fn down_stack(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Result<()> {
    let _ = compose_cmd(repo_path, manifest, override_path)
        .args(["down", "--remove-orphans"])
        .output()
        .await?;
    Ok(())
}

/// Read `.env` values from a project directory.
pub fn load_project_env(repo_path: &Path) -> BTreeMap<String, String> {
    let p = repo_path.join(".env");
    std::fs::read_to_string(&p)
        .map(|s| berth_core::envfile::parse_env(&s))
        .unwrap_or_default()
}
