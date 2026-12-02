use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use berth_core::envfile::generate_hex_secret;
use berth_core::manifest::Manifest;
use berth_core::server_config::ServerConfig;
use chrono::{DateTime, Utc};

use crate::backup::backup_postgres;
use crate::compose::compose_cmd;
use crate::logs::JobLogWriter;

#[derive(Debug, Clone)]
pub struct PgwebSession {
    pub project: String,
    pub port: u16,
    pub expires_at: DateTime<Utc>,
    pub repo_path: PathBuf,
    pub manifest: Manifest,
    pub override_path: Option<PathBuf>,
}

#[derive(Clone, Default)]
pub struct PgwebRegistry {
    sessions: Arc<Mutex<HashMap<String, PgwebSession>>>,
}

impl PgwebRegistry {
    pub fn active_url(&self, project: &str) -> Option<String> {
        let guard = self.sessions.lock().unwrap();
        let sess = guard.get(project)?;
        if sess.expires_at > Utc::now() {
            Some(format!("http://127.0.0.1:{}", sess.port))
        } else {
            None
        }
    }

    fn allocate_port(&self, range: (u16, u16)) -> Result<u16> {
        let guard = self.sessions.lock().unwrap();
        let used: Vec<u16> = guard.values().map(|s| s.port).collect();
        for port in range.0..=range.1 {
            if used.contains(&port) {
                continue;
            }
            if TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return Ok(port);
            }
        }
        bail!(
            "no free loopback port available in pgweb range {}..={}",
            range.0,
            range.1
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        &self,
        config: &ServerConfig,
        repo_path: &Path,
        manifest: &Manifest,
        override_path: Option<&Path>,
        ttl_minutes: u64,
        no_backup: bool,
        log: &JobLogWriter,
    ) -> Result<String> {
        let Some(pg) = manifest.storage.postgres.as_config() else {
            bail!(
                "storage.postgres is disabled for '{}'",
                manifest.project.name
            );
        };
        if !pg.pgweb {
            bail!(
                "pgweb is not enabled in deploy.jsonc for '{}'",
                manifest.project.name
            );
        }

        if !no_backup {
            log.line("Taking pre-pgweb safety database dump...");
            let _ = backup_postgres(config, repo_path, manifest, override_path, log).await?;
        }

        let port = self.allocate_port(config.pgweb_port_range)?;
        let user = "berth";
        let pass = generate_hex_secret(12);
        let ttl_mins = ttl_minutes.clamp(5, 240);
        let expires_at = Utc::now() + chrono::Duration::minutes(ttl_mins as i64);

        log.section(&format!("Opening ephemeral pgweb on 127.0.0.1:{}", port));
        let out = compose_cmd(repo_path, manifest, override_path)
            .env("PGWEB_PORT", port.to_string())
            .env("PGWEB_SECONDS", (ttl_mins * 60).to_string())
            .env("PGWEB_CLOSES_AT", expires_at.timestamp().to_string())
            .env("PGWEB_AUTH_USER", user)
            .env("PGWEB_AUTH_PASS", &pass)
            .args([
                "--profile",
                "pgweb",
                "up",
                "-d",
                "--force-recreate",
                "pgweb",
            ])
            .output()
            .await?;

        if !out.status.success() {
            bail!(
                "failed to start pgweb: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        let session = PgwebSession {
            project: manifest.project.name.clone(),
            port,
            expires_at,
            repo_path: repo_path.to_path_buf(),
            manifest: manifest.clone(),
            override_path: override_path.map(Path::to_path_buf),
        };
        self.sessions
            .lock()
            .unwrap()
            .insert(manifest.project.name.clone(), session);

        // Schedule auto-close timer
        let reg = self.clone();
        let proj = manifest.project.name.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_mins * 60)).await;
            let _ = reg.close(&proj).await;
        });

        // Note: credentials are returned in the RPC summary once, never logged to persistent disk logs.
        log.line(format!(
            "pgweb running on 127.0.0.1:{} (auto-closes in {}m). Forward via: ssh -L {}:127.0.0.1:{} <server>",
            port, ttl_mins, port, port
        ));
        Ok(format!(
            "http://127.0.0.1:{} | user={} pass={} | ssh -L {}:127.0.0.1:{} <server> (auto-closes in {}m)",
            port, user, pass, port, port, ttl_mins
        ))
    }

    pub async fn close(&self, project: &str) -> Result<()> {
        let sess = self.sessions.lock().unwrap().remove(project);
        if let Some(s) = sess {
            let _ = compose_cmd(&s.repo_path, &s.manifest, s.override_path.as_deref())
                .args(["--profile", "pgweb", "rm", "-sf", "pgweb"])
                .output()
                .await;
        }
        Ok(())
    }
}
