use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use berth_core::rpc::RpcEvent;
use chrono::Utc;
use tokio::sync::broadcast;

const MAX_RETENTION_FILES: usize = 100;
const RING_BUFFER_LINES: usize = 4000;

#[derive(Clone)]
pub struct LogHub {
    events: broadcast::Sender<RpcEvent>,
    buffers: Arc<Mutex<HashMap<i64, VecDeque<String>>>>,
}

impl LogHub {
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(4096);
        Self {
            events,
            buffers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RpcEvent> {
        self.events.subscribe()
    }

    pub fn broadcast(&self, event: RpcEvent) {
        let _ = self.events.send(event);
    }

    pub fn snapshot_job_lines(&self, job_id: i64) -> Option<Vec<String>> {
        let guard = self.buffers.lock().unwrap();
        guard
            .get(&job_id)
            .map(|q| q.iter().cloned().collect::<Vec<_>>())
    }

    pub fn remove_job_buffer(&self, job_id: i64) {
        self.buffers.lock().unwrap().remove(&job_id);
    }

    pub fn open_writer(
        &self,
        logs_root: &Path,
        project: &str,
        action: &str,
        job_id: i64,
    ) -> Result<JobLogWriter> {
        let dir = logs_root.join(project);
        std::fs::create_dir_all(&dir)?;
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let safe_action: String = action
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = dir.join(format!("{}-{}-{}.log", stamp, safe_action, job_id));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        prune_old_logs(&dir, MAX_RETENTION_FILES);

        self.buffers
            .lock()
            .unwrap()
            .insert(job_id, VecDeque::with_capacity(256));

        Ok(JobLogWriter {
            job_id,
            project: project.to_string(),
            path,
            file: Arc::new(Mutex::new(file)),
            hub: self.clone(),
        })
    }
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct JobLogWriter {
    pub job_id: i64,
    pub project: String,
    pub path: PathBuf,
    file: Arc<Mutex<File>>,
    hub: LogHub,
}

impl JobLogWriter {
    pub fn line(&self, msg: impl AsRef<str>) {
        let ts = Utc::now().format("%H:%M:%S");
        for raw in msg.as_ref().lines() {
            let formatted = format!("[{}] {}", ts, raw);
            if let Ok(mut f) = self.file.lock() {
                let _ = writeln!(f, "{}", formatted);
            }
            if let Ok(mut bufs) = self.hub.buffers.lock() {
                if let Some(q) = bufs.get_mut(&self.job_id) {
                    if q.len() >= RING_BUFFER_LINES {
                        q.pop_front();
                    }
                    q.push_back(formatted.clone());
                }
            }
            self.hub.broadcast(RpcEvent::JobLogLine {
                job_id: self.job_id,
                project: self.project.clone(),
                line: formatted,
            });
        }
    }

    pub fn section(&self, title: &str) {
        self.line(format!("=== {} ===", title));
    }
}

fn prune_old_logs(dir: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("log"))
        .collect();
    files.sort();
    if files.len() > keep {
        for old in &files[..files.len() - keep] {
            let _ = std::fs::remove_file(old);
        }
    }
}

pub fn read_log_file(path: &Path) -> Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path)?;
    Ok(content.lines().map(String::from).collect())
}
