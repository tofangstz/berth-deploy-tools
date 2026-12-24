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

/// Validate `information_schema.columns` rows (`column_name|is_nullable|column_default`) for `public.deploy_step`.
/// Returns `None` when the table does not exist yet or is compatible with berth-deploy's step ledger.
pub fn validate_pg_ledger_columns(rows: &str) -> Option<String> {
    let mut cols: Vec<(String, bool, bool)> = Vec::new();
    for line in rows.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, '|');
        let name = parts.next()?.trim().to_string();
        let is_nullable = parts
            .next()
            .unwrap_or("YES")
            .trim()
            .eq_ignore_ascii_case("YES");
        let has_default = !parts.next().unwrap_or("").trim().is_empty();
        cols.push((name, is_nullable, has_default));
    }
    if cols.is_empty() {
        return None;
    }

    let mut problems = Vec::new();
    let has_name = cols.iter().any(|(c, _, _)| c == "name");
    let has_applied_at = cols.iter().any(|(c, _, _)| c == "applied_at");
    if !has_name {
        problems.push("missing required column 'name'".to_string());
    }
    if !has_applied_at {
        problems.push("missing required column 'applied_at'".to_string());
    }
    let blocking: Vec<&str> = cols
        .iter()
        .filter(|(c, nullable, has_default)| c != "name" && !nullable && !has_default)
        .map(|(c, _, _)| c.as_str())
        .collect();
    if !blocking.is_empty() {
        problems.push(format!(
            "extra NOT NULL column(s) without default would reject step inserts: {}",
            blocking.join(", ")
        ));
    }

    if problems.is_empty() {
        None
    } else {
        Some(format!(
            "{} (expected `deploy_step (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`)",
            problems.join("; ")
        ))
    }
}

/// Inspect the live Postgres `public.deploy_step` table schema (if reachable) and return a diagnostic when incompatible.
pub async fn check_pg_ledger_schema(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
) -> Option<String> {
    if !uses_postgres_ledger(manifest) {
        return None;
    }
    let pg = manifest.storage.postgres.as_config()?;
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(10),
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
                "SELECT column_name, is_nullable, COALESCE(column_default, '') FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'deploy_step' ORDER BY ordinal_position;",
            ])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    validate_pg_ledger_columns(&String::from_utf8_lossy(&out.stdout))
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
    if let Some(problem) = check_pg_ledger_schema(repo_path, manifest, override_path).await {
        bail!(
            "incompatible existing Postgres deploy_step table: {}",
            problem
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_schema_accepts_empty_and_standard_table() {
        assert!(validate_pg_ledger_columns("").is_none());
        let standard = "name|NO|\napplied_at|NO|now()\n";
        assert!(validate_pg_ledger_columns(standard).is_none());
    }

    #[test]
    fn ledger_schema_rejects_legacy_incompatible_table() {
        let legacy = "name|NO|\ncommands|NO|\ndone|NO|0\nskipped|NO|false\nstarted_at|NO|now()\nfinished_at|YES|\n";
        let err = validate_pg_ledger_columns(legacy).expect("legacy table must fail validation");
        assert!(err.contains("applied_at"));
        assert!(err.contains("commands"));
    }

    #[test]
    fn ledger_schema_allows_extra_nullable_or_defaulted_columns() {
        let extended = "name|NO|\napplied_at|NO|now()\nnotes|YES|\nattempts|NO|1\n";
        assert!(validate_pg_ledger_columns(extended).is_none());
    }
}
