use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Result};
use berth_core::jsonc::parse_jsonc;
use berth_core::manifest::Manifest;
use berth_core::rpc::StepStatusEntry;
use berth_core::step::{discover_step_files, StepFile};
use chrono::{DateTime, Utc};

use crate::compose::compose_cmd;
use crate::db::StateDb;
use crate::logs::JobLogWriter;
use crate::tasks::run_task;

fn uses_postgres_ledger(manifest: &Manifest) -> bool {
    manifest
        .storage
        .postgres
        .as_config()
        .map(|p| p.step_ledger)
        .unwrap_or(false)
}

async fn ensure_pg_ledger_table(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Result<()> {
    let Some(pg) = manifest.storage.postgres.as_config() else {
        return Ok(());
    };
    let out = compose_cmd(repo_path, manifest, override_path)
        .args([
            "exec",
            "-T",
            &pg.service,
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            &pg.user,
            "-d",
            &pg.database,
            "-c",
            "CREATE TABLE IF NOT EXISTS deploy_step (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());",
        ])
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "failed to ensure deploy_step table: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub async fn read_applied_steps(
    db: &StateDb,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> BTreeMap<String, DateTime<Utc>> {
    if uses_postgres_ledger(manifest) {
        if let Some(pg) = manifest.storage.postgres.as_config() {
            if let Ok(Ok(out)) = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                compose_cmd(repo_path, manifest, override_path)
                    .args([
                        "exec",
                        "-T",
                        &pg.service,
                        "psql",
                        "-At",
                        "-F",
                        "|",
                        "-U",
                        &pg.user,
                        "-d",
                        &pg.database,
                        "-c",
                        "SELECT name, to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM deploy_step ORDER BY name;",
                    ])
                    .output(),
            )
            .await
            {
                if out.status.success() {
                    let mut map = BTreeMap::new();
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        if let Some((name, ts)) = line.split_once('|') {
                            let dt = DateTime::parse_from_rfc3339(ts.trim())
                                .map(|d| d.with_timezone(&Utc))
                                .unwrap_or_else(|_| Utc::now());
                            map.insert(name.trim().to_string(), dt);
                        }
                    }
                    return map;
                }
            }
        }
    }

    db.list_sqlite_steps(&manifest.project.name)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

async fn record_applied_step(
    db: &StateDb,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    step_name: &str,
) -> Result<()> {
    if uses_postgres_ledger(manifest) {
        if let Some(pg) = manifest.storage.postgres.as_config() {
            use std::process::Stdio;
            use tokio::io::AsyncWriteExt;
            ensure_pg_ledger_table(repo_path, manifest, override_path).await?;
            let mut child = compose_cmd(repo_path, manifest, override_path)
                .args([
                    "exec",
                    "-T",
                    &pg.service,
                    "psql",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-v",
                    &format!("step_name={}", step_name),
                    "-U",
                    &pg.user,
                    "-d",
                    &pg.database,
                    "-f",
                    "-",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(b"INSERT INTO deploy_step (name) VALUES (:'step_name') ON CONFLICT (name) DO NOTHING;\n")
                    .await?;
            }
            let out = child.wait_with_output().await?;
            if !out.status.success() {
                bail!(
                    "failed to record deploy step in Postgres: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            return Ok(());
        }
    }
    db.record_sqlite_step(&manifest.project.name, step_name)
}

/// List all discovered `deploy/steps/*.jsonc` with their applied timestamp (if any).
pub async fn list_steps_status(
    db: &StateDb,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Result<Vec<StepStatusEntry>> {
    let files = discover_step_files(repo_path)?;
    let applied = read_applied_steps(db, repo_path, manifest, override_path).await;
    let mut entries = Vec::new();
    for (name, path) in files {
        let description = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| parse_jsonc::<StepFile>(&raw).ok())
            .map(|s| s.description)
            .unwrap_or_else(|| "(invalid step JSONC)".into());
        entries.push(StepStatusEntry {
            applied_at: applied.get(&name).copied(),
            name,
            description,
        });
    }
    Ok(entries)
}

/// Run all pending deploy steps in chronological order, recording each immediately on success.
pub async fn run_pending_steps(
    db: &StateDb,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    log: &JobLogWriter,
) -> Result<usize> {
    let files = discover_step_files(repo_path)?;
    if files.is_empty() {
        return Ok(0);
    }

    if uses_postgres_ledger(manifest) {
        ensure_pg_ledger_table(repo_path, manifest, override_path).await?;
    }

    let applied = read_applied_steps(db, repo_path, manifest, override_path).await;
    let mut ran = 0usize;

    for (name, path) in files {
        if applied.contains_key(&name) {
            continue;
        }
        let raw = std::fs::read_to_string(&path)?;
        let step: StepFile = parse_jsonc(&raw)?;
        let issues = step.validate(&name, manifest);
        if !issues.is_empty() {
            bail!(
                "step '{}' failed validation: {}",
                name,
                issues
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }

        log.section(&format!("Deploy step: {} ({})", name, step.description));
        for inv in &step.run {
            run_task(
                repo_path,
                manifest,
                override_path,
                &inv.task,
                &inv.args,
                &inv.flags,
                log,
            )
            .await?;
        }

        record_applied_step(db, repo_path, manifest, override_path, &name).await?;
        log.line(format!("Recorded deploy step '{}'", name));
        ran += 1;
    }

    Ok(ran)
}
