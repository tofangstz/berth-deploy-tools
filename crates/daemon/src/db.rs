use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use berth_core::rpc::{DeploymentRecord, JobRecord, JobStatus};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone)]
pub struct ProjectRow {
    pub name: String,
    pub git_url: String,
    pub branch: String,
    pub repo_path: String,
    pub deploy_key_path: Option<String>,
    pub applied_env_fingerprint: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_backup_at: Option<DateTime<Utc>>,
    pub last_verify_at: Option<DateTime<Utc>>,
    pub last_verify_ok: Option<bool>,
    pub deployed_sha: Option<String>,
    pub last_deployed_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct StateDb {
    conn: Arc<Mutex<Connection>>,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite DB at {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS projects (
                name TEXT PRIMARY KEY,
                git_url TEXT NOT NULL,
                branch TEXT NOT NULL,
                repo_path TEXT NOT NULL,
                deploy_key_path TEXT,
                applied_env_fingerprint TEXT,
                created_at TEXT NOT NULL,
                last_backup_at TEXT,
                last_verify_at TEXT,
                last_verify_ok INTEGER,
                deployed_sha TEXT,
                last_deployed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS deployments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project TEXT NOT NULL,
                action TEXT NOT NULL,
                from_sha TEXT,
                to_sha TEXT NOT NULL,
                job_id INTEGER,
                deployed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_deployments_project_id ON deployments(project, id DESC);

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                summary TEXT NOT NULL DEFAULT '',
                log_path TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_project_started ON jobs(project, id DESC);

            CREATE TABLE IF NOT EXISTS step_ledger (
                project TEXT NOT NULL,
                step_name TEXT NOT NULL,
                applied_at TEXT NOT NULL,
                PRIMARY KEY (project, step_name)
            );

            CREATE TABLE IF NOT EXISTS alert_state (
                alert_key TEXT PRIMARY KEY,
                last_status TEXT NOT NULL,
                last_notified_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS schedule_runs (
                project TEXT NOT NULL,
                kind TEXT NOT NULL,
                last_run_at TEXT NOT NULL,
                PRIMARY KEY (project, kind)
            );
            "#,
        )?;
        // Forward-compatible column additions for existing databases.
        let _ = conn.execute("ALTER TABLE projects ADD COLUMN deployed_sha TEXT", []);
        let _ = conn.execute("ALTER TABLE projects ADD COLUMN last_deployed_at TEXT", []);

        // Mark any jobs left in "running" state from a previous daemon crash as failed.
        conn.execute(
            "UPDATE jobs SET status = 'failed', finished_at = ?1, summary = 'daemon restarted before job completed' WHERE status = 'running'",
            params![Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn upsert_project(&self, row: &ProjectRow) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO projects (
                name, git_url, branch, repo_path, deploy_key_path,
                applied_env_fingerprint, created_at, last_backup_at, last_verify_at, last_verify_ok,
                deployed_sha, last_deployed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(name) DO UPDATE SET
                git_url = excluded.git_url,
                branch = excluded.branch,
                repo_path = excluded.repo_path,
                deploy_key_path = COALESCE(excluded.deploy_key_path, projects.deploy_key_path)
            "#,
            params![
                row.name,
                row.git_url,
                row.branch,
                row.repo_path,
                row.deploy_key_path,
                row.applied_env_fingerprint,
                row.created_at.to_rfc3339(),
                row.last_backup_at.map(|d| d.to_rfc3339()),
                row.last_verify_at.map(|d| d.to_rfc3339()),
                row.last_verify_ok.map(|b| if b { 1i64 } else { 0i64 }),
                row.deployed_sha,
                row.last_deployed_at.map(|d| d.to_rfc3339()),
            ],
        )?;
        Ok(())
    }

    pub fn list_projects(&self) -> Result<Vec<ProjectRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name, git_url, branch, repo_path, deploy_key_path, applied_env_fingerprint, created_at, last_backup_at, last_verify_at, last_verify_ok, deployed_sha, last_deployed_at FROM projects ORDER BY name ASC",
        )?;
        let rows = stmt
            .query_map([], map_project_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_project(&self, name: &str) -> Result<Option<ProjectRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name, git_url, branch, repo_path, deploy_key_path, applied_env_fingerprint, created_at, last_backup_at, last_verify_at, last_verify_ok, deployed_sha, last_deployed_at FROM projects WHERE name = ?1",
        )?;
        Ok(stmt.query_row(params![name], map_project_row).optional()?)
    }

    pub fn delete_project(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let affected = conn.execute("DELETE FROM projects WHERE name = ?1", params![name])?;
        Ok(affected > 0)
    }

    pub fn set_applied_env_fingerprint(&self, name: &str, fp: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE projects SET applied_env_fingerprint = ?1 WHERE name = ?2",
            params![fp, name],
        )?;
        Ok(())
    }

    pub fn record_backup_time(&self, name: &str, at: DateTime<Utc>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE projects SET last_backup_at = ?1 WHERE name = ?2",
            params![at.to_rfc3339(), name],
        )?;
        Ok(())
    }

    pub fn record_verify_result(&self, name: &str, at: DateTime<Utc>, ok: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE projects SET last_verify_at = ?1, last_verify_ok = ?2 WHERE name = ?3",
            params![at.to_rfc3339(), if ok { 1i64 } else { 0i64 }, name],
        )?;
        Ok(())
    }

    pub fn record_deployment(
        &self,
        project: &str,
        action: &str,
        from_sha: Option<&str>,
        to_sha: &str,
        job_id: Option<i64>,
        update_deployed_sha: bool,
    ) -> Result<DeploymentRecord> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO deployments (project, action, from_sha, to_sha, job_id, deployed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![project, action, from_sha, to_sha, job_id, now_str],
        )?;
        let id = conn.last_insert_rowid();
        if update_deployed_sha {
            conn.execute(
                "UPDATE projects SET deployed_sha = ?1, last_deployed_at = ?2 WHERE name = ?3",
                params![to_sha, now_str, project],
            )?;
        }
        Ok(DeploymentRecord {
            id,
            project: project.to_string(),
            action: action.to_string(),
            from_sha: from_sha.map(String::from),
            to_sha: to_sha.to_string(),
            job_id,
            deployed_at: now,
        })
    }

    pub fn list_deployments(&self, project: &str, limit: usize) -> Result<Vec<DeploymentRecord>> {
        let conn = self.conn.lock().unwrap();
        let limit_i = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, project, action, from_sha, to_sha, job_id, deployed_at FROM deployments WHERE project = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![project, limit_i], map_deployment_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn create_job(&self, project: &str, action: &str, log_path: &str) -> Result<JobRecord> {
        let now = Utc::now();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO jobs (project, action, status, started_at, summary, log_path) VALUES (?1, ?2, 'running', ?3, '', ?4)",
            params![project, action, now.to_rfc3339(), log_path],
        )?;
        let id = conn.last_insert_rowid();
        Ok(JobRecord {
            id,
            project: project.to_string(),
            action: action.to_string(),
            status: JobStatus::Running,
            started_at: now,
            finished_at: None,
            summary: String::new(),
            log_path: log_path.to_string(),
        })
    }

    pub fn update_job_log_path(&self, job_id: i64, log_path: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE jobs SET log_path = ?1 WHERE id = ?2",
            params![log_path, job_id],
        )?;
        Ok(())
    }

    pub fn finish_job(&self, job_id: i64, status: JobStatus, summary: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE jobs SET status = ?1, finished_at = ?2, summary = ?3 WHERE id = ?4",
            params![status.to_string(), Utc::now().to_rfc3339(), summary, job_id],
        )?;
        Ok(())
    }

    pub fn get_job(&self, job_id: i64) -> Result<Option<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, project, action, status, started_at, finished_at, summary, log_path FROM jobs WHERE id = ?1",
        )?;
        Ok(stmt.query_row(params![job_id], map_job_row).optional()?)
    }

    pub fn list_jobs(&self, project: Option<&str>, limit: usize) -> Result<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap();
        let limit_i = limit.clamp(1, 500) as i64;
        if let Some(proj) = project {
            let mut stmt = conn.prepare(
                "SELECT id, project, action, status, started_at, finished_at, summary, log_path FROM jobs WHERE project = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![proj, limit_i], map_job_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, project, action, status, started_at, finished_at, summary, log_path FROM jobs ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit_i], map_job_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        }
    }

    pub fn list_sqlite_steps(&self, project: &str) -> Result<Vec<(String, DateTime<Utc>)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT step_name, applied_at FROM step_ledger WHERE project = ?1 ORDER BY step_name ASC",
        )?;
        let rows = stmt
            .query_map(params![project], |r| {
                let name: String = r.get(0)?;
                let ts: String = r.get(1)?;
                Ok((name, parse_dt(&ts)))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn record_sqlite_step(&self, project: &str, step_name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO step_ledger (project, step_name, applied_at) VALUES (?1, ?2, ?3)",
            params![project, step_name, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_alert_state(&self, key: &str) -> Result<Option<(String, DateTime<Utc>)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT last_status, last_notified_at FROM alert_state WHERE alert_key = ?1",
        )?;
        Ok(stmt
            .query_row(params![key], |r| {
                let s: String = r.get(0)?;
                let ts: String = r.get(1)?;
                Ok((s, parse_dt(&ts)))
            })
            .optional()?)
    }

    pub fn set_alert_state(&self, key: &str, status: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO alert_state (alert_key, last_status, last_notified_at) VALUES (?1, ?2, ?3)
            ON CONFLICT(alert_key) DO UPDATE SET last_status = excluded.last_status, last_notified_at = excluded.last_notified_at
            "#,
            params![key, status, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_last_schedule_run(
        &self,
        project: &str,
        kind: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT last_run_at FROM schedule_runs WHERE project = ?1 AND kind = ?2")?;
        Ok(stmt
            .query_row(params![project, kind], |r| {
                let ts: String = r.get(0)?;
                Ok(parse_dt(&ts))
            })
            .optional()?)
    }

    pub fn set_last_schedule_run(
        &self,
        project: &str,
        kind: &str,
        at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO schedule_runs (project, kind, last_run_at) VALUES (?1, ?2, ?3)
            ON CONFLICT(project, kind) DO UPDATE SET last_run_at = excluded.last_run_at
            "#,
            params![project, kind, at.to_rfc3339()],
        )?;
        Ok(())
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_project_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectRow> {
    let created: String = r.get(6)?;
    let last_backup: Option<String> = r.get(7)?;
    let last_verify: Option<String> = r.get(8)?;
    let last_verify_ok: Option<i64> = r.get(9)?;
    let deployed_sha: Option<String> = r.get(10)?;
    let last_deployed_at: Option<String> = r.get(11)?;
    Ok(ProjectRow {
        name: r.get(0)?,
        git_url: r.get(1)?,
        branch: r.get(2)?,
        repo_path: r.get(3)?,
        deploy_key_path: r.get(4)?,
        applied_env_fingerprint: r.get(5)?,
        created_at: parse_dt(&created),
        last_backup_at: last_backup.as_deref().map(parse_dt),
        last_verify_at: last_verify.as_deref().map(parse_dt),
        last_verify_ok: last_verify_ok.map(|v| v != 0),
        deployed_sha,
        last_deployed_at: last_deployed_at.as_deref().map(parse_dt),
    })
}

fn map_deployment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeploymentRecord> {
    let deployed_at: String = r.get(6)?;
    Ok(DeploymentRecord {
        id: r.get(0)?,
        project: r.get(1)?,
        action: r.get(2)?,
        from_sha: r.get(3)?,
        to_sha: r.get(4)?,
        job_id: r.get(5)?,
        deployed_at: parse_dt(&deployed_at),
    })
}

fn map_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    let status_str: String = r.get(3)?;
    let status = match status_str.as_str() {
        "running" => JobStatus::Running,
        "succeeded" => JobStatus::Succeeded,
        _ => JobStatus::Failed,
    };
    let started: String = r.get(4)?;
    let finished: Option<String> = r.get(5)?;
    Ok(JobRecord {
        id: r.get(0)?,
        project: r.get(1)?,
        action: r.get(2)?,
        status,
        started_at: parse_dt(&started),
        finished_at: finished.as_deref().map(parse_dt),
        summary: r.get(6)?,
        log_path: r.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_projects_jobs_and_step_ledger() {
        let db = StateDb::open_in_memory().unwrap();
        let row = ProjectRow {
            name: "alpha".into(),
            git_url: "https://example.org/alpha.git".into(),
            branch: "main".into(),
            repo_path: "/srv/berth/alpha".into(),
            deploy_key_path: None,
            applied_env_fingerprint: None,
            created_at: Utc::now(),
            last_backup_at: None,
            last_verify_at: None,
            last_verify_ok: None,
            deployed_sha: None,
            last_deployed_at: None,
        };
        db.upsert_project(&row).unwrap();
        assert_eq!(db.list_projects().unwrap().len(), 1);

        let job = db.create_job("alpha", "update", "/tmp/job.log").unwrap();
        assert_eq!(job.status, JobStatus::Running);
        db.finish_job(job.id, JobStatus::Succeeded, "deployed abc123")
            .unwrap();
        let fetched = db.get_job(job.id).unwrap().unwrap();
        assert_eq!(fetched.status, JobStatus::Succeeded);
        assert_eq!(fetched.summary, "deployed abc123");

        let dep = db
            .record_deployment("alpha", "update", None, "abc1234567890", Some(job.id), true)
            .unwrap();
        assert_eq!(dep.to_sha, "abc1234567890");
        let proj = db.get_project("alpha").unwrap().unwrap();
        assert_eq!(proj.deployed_sha.as_deref(), Some("abc1234567890"));
        assert!(proj.last_deployed_at.is_some());
        assert_eq!(db.list_deployments("alpha", 10).unwrap().len(), 1);

        db.record_sqlite_step("alpha", "20261202-1200-init.jsonc")
            .unwrap();
        db.record_sqlite_step("alpha", "20261202-1200-init.jsonc")
            .unwrap();
        assert_eq!(db.list_sqlite_steps("alpha").unwrap().len(), 1);
    }
}
