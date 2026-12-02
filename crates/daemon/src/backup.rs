use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{bail, Context, Result};
use berth_core::envfile::atomic_write_secret_file;
use berth_core::manifest::{InheritOrOff, Manifest, OffsiteConfig, RetentionConfig};
use berth_core::rpc::BackupEntry;
use berth_core::server_config::ServerConfig;
use chrono::{DateTime, Utc};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::compose::compose_cmd;
use crate::logs::JobLogWriter;
use crate::offsite::{decrypt_age_passphrase, encrypt_age_passphrase, S3Client};

pub fn resolve_offsite<'a>(
    manifest: &'a Manifest,
    server: &'a ServerConfig,
) -> Option<&'a OffsiteConfig> {
    match &manifest.backups.offsite {
        InheritOrOff::Keyword(k) => match k {
            berth_core::manifest::InheritOrOffKeyword::Off => None,
            berth_core::manifest::InheritOrOffKeyword::Inherit => server.defaults.offsite.as_ref(),
        },
        InheritOrOff::Config(c) => Some(c),
    }
}

pub fn resolve_retention<'a>(
    manifest: &'a Manifest,
    server: &'a ServerConfig,
) -> &'a RetentionConfig {
    match &manifest.backups.retention {
        InheritOrOff::Config(c) => c,
        _ => &server.defaults.retention,
    }
}

pub fn list_local_backups(config: &ServerConfig, project: &str) -> Vec<BackupEntry> {
    let dir = config.backups_dir().join(project);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".part") {
            continue;
        }
        let kind = if name.starts_with("db-") {
            "postgres"
        } else if name.starts_with("vol-") {
            "volume"
        } else if name.starts_with("cmd-") {
            "command"
        } else {
            "other"
        };
        let meta = entry.metadata().ok();
        let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified_at = meta
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);
        out.push(BackupEntry {
            filename: name.to_string(),
            kind: kind.to_string(),
            size_bytes,
            location: "local".into(),
            modified_at,
        });
    }
    out.sort_by(|a, b| b.filename.cmp(&a.filename));
    out
}

/// Run a Postgres dump (`db-<stamp>.dump`) atomically via `.part` with `0600` permissions.
pub async fn backup_postgres(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    log: &JobLogWriter,
) -> Result<Option<PathBuf>> {
    let Some(pg) = manifest.storage.postgres.as_config() else {
        log.line("Postgres is disabled ('off'); skipping database dump.");
        return Ok(None);
    };

    let dir = config.backups_dir().join(&manifest.project.name);
    std::fs::create_dir_all(&dir)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let final_path = dir.join(format!("db-{}.dump", stamp));
    let part_path = dir.join(format!("db-{}.dump.part", stamp));

    log.section("Creating PostgreSQL dump");
    let out = compose_cmd(repo_path, manifest, override_path)
        .args([
            "exec",
            "-T",
            &pg.service,
            "pg_dump",
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "-U",
            &pg.user,
            "-d",
            &pg.database,
        ])
        .output()
        .await
        .context("failed to execute pg_dump")?;

    if !out.status.success() {
        bail!(
            "pg_dump failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if out.stdout.is_empty() {
        bail!("pg_dump produced empty output");
    }

    atomic_write_secret_file(&part_path, &out.stdout)?;
    std::fs::rename(&part_path, &final_path)?;
    log.line(format!(
        "Saved {} ({} bytes)",
        final_path.display(),
        out.stdout.len()
    ));

    let retention = resolve_retention(manifest, config);
    prune_local(&dir, "db-", retention.local_db_keep);

    Ok(Some(final_path))
}

/// Archive all declared `storage.volumes` and `storage.commands` locally.
pub async fn backup_volumes_and_commands(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    log: &JobLogWriter,
) -> Result<Vec<PathBuf>> {
    let dir = config.backups_dir().join(&manifest.project.name);
    std::fs::create_dir_all(&dir)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let retention = resolve_retention(manifest, config);
    let mut created = Vec::new();

    for vol in &manifest.storage.volumes {
        let docker_vol = format!("{}_{}", manifest.project.name, vol.volume);
        log.section(&format!("Archiving volume '{}' ({})", vol.name, docker_vol));
        let out = Command::new("docker")
            .args([
                "run",
                "--rm",
                "-v",
                &format!("{}:/src:ro", docker_vol),
                "alpine:3",
                "tar",
                "-czf",
                "-",
                "-C",
                "/src",
                ".",
            ])
            .output()
            .await
            .context("failed to archive Docker volume")?;
        if !out.status.success() {
            bail!(
                "volume backup '{}' failed: {}",
                vol.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let final_path = dir.join(format!("vol-{}-{}.tar.gz", vol.name, stamp));
        let part_path = dir.join(format!("vol-{}-{}.tar.gz.part", vol.name, stamp));
        atomic_write_secret_file(&part_path, &out.stdout)?;
        std::fs::rename(&part_path, &final_path)?;
        log.line(format!(
            "Saved {} ({} bytes)",
            final_path.display(),
            out.stdout.len()
        ));
        prune_local(
            &dir,
            &format!("vol-{}-", vol.name),
            retention.local_volume_keep,
        );
        created.push(final_path);
    }

    for cmd_spec in &manifest.storage.commands {
        log.section(&format!("Running custom backup hook '{}'", cmd_spec.name));
        let mut cmd = compose_cmd(repo_path, manifest, override_path);
        cmd.args(["exec", "-T", &cmd_spec.service]);
        for part in &cmd_spec.dump_command {
            cmd.arg(part);
        }
        let out = cmd.output().await?;
        if !out.status.success() {
            bail!(
                "custom dump '{}' failed: {}",
                cmd_spec.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let final_path = dir.join(format!("cmd-{}-{}.bin", cmd_spec.name, stamp));
        atomic_write_secret_file(&final_path, &out.stdout)?;
        prune_local(
            &dir,
            &format!("cmd-{}-", cmd_spec.name),
            retention.local_volume_keep,
        );
        created.push(final_path);
    }

    Ok(created)
}

/// Upload newly created backup files + `age`-encrypted `.env` to off-site S3 and prune old remote objects.
pub async fn upload_offsite(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    files: &[PathBuf],
    log: &JobLogWriter,
) -> Result<()> {
    let Some(offsite_cfg) = resolve_offsite(manifest, config) else {
        log.line("Off-site backups are not configured; skipping S3 upload.");
        return Ok(());
    };
    let s3 = S3Client::new(offsite_cfg.clone())?;
    let retention = resolve_retention(manifest, config);
    let proj = &manifest.project.name;

    log.section("Uploading backups to off-site S3");
    for path in files {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid backup filename")?;
        let key = format!("{}/{}", proj, fname);
        s3.put_file(&key, path).await?;
        log.line(format!("Uploaded s3://{}/{}", offsite_cfg.bucket, key));
    }

    // Encrypt and upload `.env` if passphrase is configured
    let env_path = repo_path.join(".env");
    if env_path.is_file() {
        if let Some(pass) = offsite_cfg.env_passphrase.as_deref() {
            let pass_val = if let Some(var) = pass.strip_prefix("env:") {
                std::env::var(var).unwrap_or_default()
            } else {
                pass.to_string()
            };
            if !pass_val.is_empty() {
                let raw = std::fs::read(&env_path)?;
                let encrypted = encrypt_age_passphrase(&raw, &pass_val)?;
                let key = format!("{}/env.age", proj);
                s3.put_bytes(&key, encrypted).await?;
                log.line(format!("Uploaded age-encrypted .env to {}", key));
            }
        }
    }

    // Prune remote objects
    let _ = s3
        .prune_prefix(&format!("{}/", proj), "db-", retention.offsite_db_keep)
        .await;
    for vol in &manifest.storage.volumes {
        let _ = s3
            .prune_prefix(
                &format!("{}/", proj),
                &format!("vol-{}-", vol.name),
                retention.offsite_volume_keep,
            )
            .await;
    }

    Ok(())
}

/// Verify a Postgres backup by restoring into a temporary `<db>_verify` DB, counting tables/rows,
/// and ALWAYS dropping the temp database afterward.
pub async fn verify_postgres_backup(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    backup_file: Option<&str>,
    log: &JobLogWriter,
) -> Result<String> {
    let Some(pg) = manifest.storage.postgres.as_config() else {
        bail!(
            "project '{}' has storage.postgres disabled",
            manifest.project.name
        );
    };

    let dir = config.backups_dir().join(&manifest.project.name);
    let target = match backup_file {
        Some(f) => dir.join(f),
        None => {
            let newest = list_local_backups(config, &manifest.project.name)
                .into_iter()
                .find(|b| b.kind == "postgres")
                .context("no local Postgres backup found to verify")?;
            dir.join(newest.filename)
        }
    };
    if !target.is_file() {
        bail!("backup file not found: {}", target.display());
    }

    let verify_db = format!("{}_verify", pg.database);
    log.section(&format!(
        "Verifying {} into temp DB '{}'",
        target.file_name().unwrap_or_default().to_string_lossy(),
        verify_db
    ));

    // Drop any leftover verify DB, then create fresh
    let drop_sql = format!("DROP DATABASE IF EXISTS \"{}\";", verify_db);
    let create_sql = format!("CREATE DATABASE \"{}\";", verify_db);
    run_psql_admin(
        repo_path,
        manifest,
        override_path,
        &pg.service,
        &pg.user,
        &drop_sql,
    )
    .await?;
    run_psql_admin(
        repo_path,
        manifest,
        override_path,
        &pg.service,
        &pg.user,
        &create_sql,
    )
    .await?;

    let verify_result = async {
        let dump_bytes = tokio::fs::read(&target).await?;
        let mut restore = compose_cmd(repo_path, manifest, override_path);
        restore
            .args([
                "exec",
                "-T",
                &pg.service,
                "pg_restore",
                "--single-transaction",
                "--no-owner",
                "--no-privileges",
                "-U",
                &pg.user,
                "-d",
                &verify_db,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = restore.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&dump_bytes).await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!(
                "pg_restore verify failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        let count_out = compose_cmd(repo_path, manifest, override_path)
            .args([
                "exec",
                "-T",
                &pg.service,
                "psql",
                "-At",
                "-U",
                &pg.user,
                "-d",
                &verify_db,
                "-c",
                "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';",
            ])
            .output()
            .await?;
        let table_count = String::from_utf8_lossy(&count_out.stdout)
            .trim()
            .to_string();
        let summary = format!(
            "Verified {} ({} public tables restored cleanly)",
            target.file_name().unwrap_or_default().to_string_lossy(),
            table_count
        );
        log.line(&summary);
        Ok(summary)
    }
    .await;

    // ALWAYS drop temp verify DB
    let _ = run_psql_admin(
        repo_path,
        manifest,
        override_path,
        &pg.service,
        &pg.user,
        &drop_sql,
    )
    .await;

    verify_result
}

/// Restore a Postgres backup (`db-*.dump`) or volume backup (`vol-<name>-*.tar.gz`).
pub async fn restore_backup(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    backup_file: &str,
    skip_pre_backup: bool,
    log: &JobLogWriter,
) -> Result<()> {
    let dir = config.backups_dir().join(&manifest.project.name);
    let path = dir.join(backup_file);
    if !path.is_file() {
        bail!("backup file not found: {}", path.display());
    }

    if backup_file.starts_with("db-") {
        let Some(pg) = manifest.storage.postgres.as_config() else {
            bail!(
                "storage.postgres is disabled for '{}'",
                manifest.project.name
            );
        };
        if !skip_pre_backup {
            log.line("Taking pre-restore safety backup first...");
            let _ = backup_postgres(config, repo_path, manifest, override_path, log).await?;
        }
        log.section(&format!("Restoring PostgreSQL from {}", backup_file));
        // Stop rollout service so connections close cleanly
        let _ = compose_cmd(repo_path, manifest, override_path)
            .args(["stop", &manifest.deploy.rollout_service])
            .output()
            .await;

        let terminate_sql = format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}' AND pid <> pg_backend_pid();",
            pg.database
        );
        let _ = run_psql_admin(
            repo_path,
            manifest,
            override_path,
            &pg.service,
            &pg.user,
            &terminate_sql,
        )
        .await;
        run_psql_admin(
            repo_path,
            manifest,
            override_path,
            &pg.service,
            &pg.user,
            &format!("DROP DATABASE IF EXISTS \"{}\";", pg.database),
        )
        .await?;
        run_psql_admin(
            repo_path,
            manifest,
            override_path,
            &pg.service,
            &pg.user,
            &format!("CREATE DATABASE \"{}\";", pg.database),
        )
        .await?;

        let dump_bytes = tokio::fs::read(&path).await?;
        let mut restore = compose_cmd(repo_path, manifest, override_path);
        restore
            .args([
                "exec",
                "-T",
                &pg.service,
                "pg_restore",
                "--no-owner",
                "--no-privileges",
                "-U",
                &pg.user,
                "-d",
                &pg.database,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = restore.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&dump_bytes).await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!(
                "pg_restore failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        // Restart rollout service
        let _ = compose_cmd(repo_path, manifest, override_path)
            .args(["start", &manifest.deploy.rollout_service])
            .output()
            .await;
        log.line("Database restore completed and app restarted.");
        return Ok(());
    }

    if let Some(rest) = backup_file.strip_prefix("vol-") {
        let Some(vol) = manifest
            .storage
            .volumes
            .iter()
            .find(|v| rest.starts_with(&format!("{}-", v.name)))
        else {
            bail!(
                "backup '{}' does not match any declared storage.volumes entry",
                backup_file
            );
        };
        let docker_vol = format!("{}_{}", manifest.project.name, vol.volume);
        log.section(&format!(
            "Restoring volume '{}' from {}",
            docker_vol, backup_file
        ));
        let archive_bytes = tokio::fs::read(&path).await?;
        let mut child = Command::new("docker")
            .args([
                "run",
                "--rm",
                "-i",
                "-v",
                &format!("{}:/dst", docker_vol),
                "alpine:3",
                "sh",
                "-c",
                "rm -rf /dst/* /dst/.[!.]* && tar -xzf - -C /dst",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&archive_bytes).await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!(
                "volume restore failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        log.line("Volume restore completed.");
        return Ok(());
    }

    bail!("unsupported backup filename '{}'", backup_file);
}

/// Disaster recovery: download `<project>/env.age` (decrypting with passphrase) and newest backups from S3.
pub async fn recover_project_from_offsite(
    config: &ServerConfig,
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    passphrase: &str,
    log: &JobLogWriter,
) -> Result<()> {
    let Some(offsite_cfg) = resolve_offsite(manifest, config) else {
        bail!("off-site S3 is not configured");
    };
    let s3 = S3Client::new(offsite_cfg.clone())?;
    let proj = &manifest.project.name;

    log.section(&format!(
        "Recovering '{}' from S3 bucket '{}'",
        proj, offsite_cfg.bucket
    ));
    // 1. Decrypt .env if env.age exists
    if let Ok(enc) = s3.get_bytes(&format!("{}/env.age", proj)).await {
        let plain = decrypt_age_passphrase(&enc, passphrase)?;
        atomic_write_secret_file(&repo_path.join(".env"), &plain)?;
        log.line("Restored and decrypted .env from env.age");
    }

    // 2. Download newest db dump and volume archives
    let objects = s3.list(&format!("{}/", proj)).await?;
    let local_dir = config.backups_dir().join(proj);
    std::fs::create_dir_all(&local_dir)?;

    let mut db_keys: Vec<String> = objects
        .iter()
        .filter_map(|o| {
            let fname = o.key.rsplit('/').next()?;
            fname.starts_with("db-").then(|| fname.to_string())
        })
        .collect();
    db_keys.sort();
    if let Some(newest_db) = db_keys.last() {
        let bytes = s3.get_bytes(&format!("{}/{}", proj, newest_db)).await?;
        atomic_write_secret_file(&local_dir.join(newest_db), &bytes)?;
        log.line(format!("Downloaded {}", newest_db));
        restore_backup(
            config,
            repo_path,
            manifest,
            override_path,
            newest_db,
            true,
            log,
        )
        .await?;
    }

    for vol in &manifest.storage.volumes {
        let prefix = format!("vol-{}-", vol.name);
        let mut vol_keys: Vec<String> = objects
            .iter()
            .filter_map(|o| {
                let fname = o.key.rsplit('/').next()?;
                fname.starts_with(&prefix).then(|| fname.to_string())
            })
            .collect();
        vol_keys.sort();
        if let Some(newest_vol) = vol_keys.last() {
            let bytes = s3.get_bytes(&format!("{}/{}", proj, newest_vol)).await?;
            atomic_write_secret_file(&local_dir.join(newest_vol), &bytes)?;
            log.line(format!("Downloaded {}", newest_vol));
            restore_backup(
                config,
                repo_path,
                manifest,
                override_path,
                newest_vol,
                true,
                log,
            )
            .await?;
        }
    }

    Ok(())
}

async fn run_psql_admin(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    service: &str,
    user: &str,
    sql: &str,
) -> Result<()> {
    let out = compose_cmd(repo_path, manifest, override_path)
        .args([
            "exec",
            "-T",
            service,
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            user,
            "-d",
            "postgres",
            "-c",
            sql,
        ])
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "psql failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn prune_local(dir: &Path, prefix: &str, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.starts_with(prefix) && !n.ends_with(".part"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    if files.len() > keep {
        for old in &files[..files.len() - keep] {
            let _ = std::fs::remove_file(old);
        }
    }
}
