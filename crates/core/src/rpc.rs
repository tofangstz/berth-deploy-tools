use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::envfile::{EnvDiffEntry, EnvValidationError};
use crate::manifest::{EnvScope, EnvVarKind};
use crate::radar::{RadarReport, RadarUiSessionInfo};

/// Wire message from client (CLI or TUI) to daemon over Unix socket (NDJSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientFrame {
    pub id: u64,
    pub request: RpcRequest,
}

/// Wire message from daemon to client (NDJSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Response {
        id: u64,
        result: Result<RpcResponse, String>,
    },
    Event(RpcEvent),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    ServerStatus,
    ListProjects,
    GetProject {
        project: String,
    },
    /// Step 1 of onboarding: clone (optional deploy key), validate manifest + steps + compose.
    OnboardPreflight {
        git_url: String,
        branch: Option<String>,
        name_override: Option<String>,
        generate_deploy_key: bool,
    },
    /// Step 2 of onboarding: register project after preflight (or direct CLI add).
    AddProject {
        git_url: String,
        branch: Option<String>,
        name_override: Option<String>,
        generate_deploy_key: bool,
    },
    RemoveProject {
        project: String,
        delete_files: bool,
    },
    /// Preview incoming commits, .env changes, migrations, and pending steps before updating.
    PlanUpdate {
        project: String,
        #[serde(default)]
        target_ref: Option<String>,
    },
    /// Start an async job (returns `job_id`; subscribe via `SubscribeJob` for live logs).
    StartUpdate {
        project: String,
        force_rebuild: bool,
        #[serde(default)]
        target_ref: Option<String>,
        #[serde(default)]
        skip_radar: bool,
    },
    StartApply {
        project: String,
    },
    StartRollback {
        project: String,
        target_tag: Option<String>,
    },
    StartBackup {
        project: String,
        include_volumes: bool,
        upload_offsite: bool,
    },
    StartRestore {
        project: String,
        backup_file: String,
        skip_pre_backup: bool,
    },
    StartVerify {
        project: String,
        backup_file: Option<String>,
    },
    StartOffsiteTest {
        project: Option<String>,
    },
    StartRecover {
        project: Option<String>,
        passphrase: String,
    },
    StartRunTask {
        project: String,
        task: String,
        args: BTreeMap<String, Value>,
        flags: BTreeMap<String, Value>,
    },
    StartRunSteps {
        project: String,
    },
    StartCertInstall {
        project: String,
        source_dir: String,
    },
    StartPgweb {
        project: String,
        ttl_minutes: Option<u64>,
        no_backup: bool,
    },
    StopPgweb {
        project: String,
    },
    StartRadarScan {
        project: String,
        #[serde(default = "default_true")]
        push_webhook: bool,
    },
    GetRadarStatus {
        project: Option<String>,
    },
    SetMaintenance {
        project: String,
        enabled: bool,
        reason: Option<String>,
    },
    CancelMaintenanceGrace {
        project: String,
    },
    StartRadarUi {
        ttl_minutes: Option<u64>,
    },
    StopRadarUi,
    GetRadarUiStatus,
    StartSelfUpdate,
    ReloadEdgeCaddy,
    /// .env schema-aware inspection & atomic save
    GetEnv {
        project: String,
    },
    SaveEnv {
        project: String,
        values: BTreeMap<String, String>,
    },
    DiffEnv {
        project: String,
        values: BTreeMap<String, String>,
    },
    ListJobs {
        project: Option<String>,
        limit: usize,
    },
    GetJobLog {
        job_id: i64,
    },
    ListRollbackTags {
        project: String,
    },
    ListBackups {
        project: String,
    },
    ListTasks {
        project: String,
    },
    ListSteps {
        project: String,
    },
    ListDeployments {
        project: String,
        limit: usize,
    },
    SubscribeJob {
        job_id: i64,
    },
    SubscribeEvents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum RpcResponse {
    Pong {
        version: String,
    },
    ServerStatus(ServerStatusInfo),
    Projects(Vec<ProjectSummary>),
    ProjectDetail(Box<ProjectDetail>),
    Preflight(PreflightResult),
    JobStarted {
        job_id: i64,
        project: String,
        action: String,
    },
    EnvSnapshot(EnvSnapshot),
    EnvSaved {
        apply_needed: bool,
        diff: Vec<EnvDiffEntry>,
    },
    EnvDiff {
        diff: Vec<EnvDiffEntry>,
        errors: Vec<EnvValidationError>,
    },
    Jobs(Vec<JobRecord>),
    JobLog {
        job: JobRecord,
        lines: Vec<String>,
    },
    RollbackTags(Vec<RollbackTagInfo>),
    Backups(Vec<BackupEntry>),
    Tasks(Vec<TaskSummary>),
    Steps(Vec<StepStatusEntry>),
    UpdatePlan(Box<UpdatePlan>),
    Deployments(Vec<DeploymentRecord>),
    RadarStatus(Vec<RadarReport>),
    RadarUiStatus(Option<RadarUiSessionInfo>),
    Ok {
        message: String,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RpcEvent {
    JobLogLine {
        job_id: i64,
        project: String,
        line: String,
    },
    JobFinished {
        job_id: i64,
        project: String,
        status: JobStatus,
        summary: String,
    },
    ProjectStatusUpdated(Box<ProjectSummary>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Succeeded,
    Failed,
}

impl std::fmt::Display for JobStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Running => write!(f, "running"),
            Self::Succeeded => write!(f, "succeeded"),
            Self::Failed => write!(f, "failed"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatusInfo {
    pub version: String,
    pub edge_caddy_running: bool,
    pub edge_network: String,
    pub disk_used_percent: Option<u8>,
    pub project_count: usize,
    pub running_jobs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub name: String,
    pub git_url: String,
    pub branch: String,
    pub current_sha: Option<String>,
    pub deployed_sha: Option<String>,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub incoming_commits: usize,
    pub dirty_git: bool,
    pub env_apply_needed: bool,
    pub env_errors: usize,
    pub pending_steps: usize,
    pub running_job_id: Option<i64>,
    pub running_action: Option<String>,
    pub services: Vec<ServiceStatus>,
    pub health_checks: Vec<HealthCheckResult>,
    pub last_backup_at: Option<DateTime<Utc>>,
    pub last_verify_ok: Option<bool>,
    pub cert_days_remaining: Option<i64>,
    pub pgweb_url: Option<String>,
    #[serde(default)]
    pub radar_max_score: Option<f32>,
    #[serde(default)]
    pub radar_has_kev: bool,
    #[serde(default)]
    pub maintenance_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectDetail {
    pub summary: ProjectSummary,
    pub repo_path: String,
    pub domains: Vec<String>,
    pub has_postgres: bool,
    pub has_pgweb: bool,
    pub volumes: Vec<String>,
    pub deploy_key_pub: Option<String>,
    pub recent_jobs: Vec<JobRecord>,
    pub recent_deployments: Vec<DeploymentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub state: String,
    pub health: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckResult {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightResult {
    pub ok: bool,
    pub project_name: Option<String>,
    pub branch: Option<String>,
    pub deploy_key_pub: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: i64,
    pub project: String,
    pub action: String,
    pub status: JobStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub summary: String,
    pub log_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvFieldView {
    pub key: String,
    pub value: String,
    pub kind: EnvVarKind,
    pub scope: EnvScope,
    pub group: String,
    pub description: Option<String>,
    pub default: Option<String>,
    pub values: Option<Vec<String>>,
    pub bytes: Option<usize>,
    pub immutable_after_init: bool,
    pub sensitive: bool,
    pub locked: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSnapshot {
    pub project: String,
    pub storage_initialized: bool,
    pub apply_needed: bool,
    pub fields: Vec<EnvFieldView>,
    pub custom_values: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackTagInfo {
    pub tag: String,
    pub image: String,
    pub created: String,
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEntry {
    pub filename: String,
    pub kind: String,
    pub size_bytes: u64,
    pub location: String,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSummary {
    pub name: String,
    pub description: String,
    pub allow_in_steps: bool,
    pub args: Vec<String>,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepStatusEntry {
    pub name: String,
    pub description: String,
    pub applied_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentRecord {
    pub id: i64,
    pub project: String,
    pub action: String,
    pub from_sha: Option<String>,
    pub to_sha: String,
    pub job_id: Option<i64>,
    pub deployed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitInfo {
    pub sha: String,
    pub short_sha: String,
    pub subject: String,
    pub author: String,
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedStep {
    pub name: String,
    pub description: String,
    pub has_replace_flag: bool,
    pub tasks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedEnvChange {
    pub key: String,
    pub change: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub project: String,
    pub branch: String,
    pub deployed_sha: Option<String>,
    pub current_sha: String,
    pub target_sha: String,
    pub target_ref: String,
    pub commits: Vec<CommitInfo>,
    pub changed_files: Vec<String>,
    pub migrations_changed: bool,
    pub compose_changed: bool,
    pub caddy_changed: bool,
    pub manifest_changed: bool,
    pub env_changes: Vec<PlannedEnvChange>,
    pub env_validation_errors: Vec<EnvValidationError>,
    pub pending_steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_all_sequence_rpc_responses() {
        let frames = vec![
            ServerFrame::Response {
                id: 1,
                result: Ok(RpcResponse::Projects(vec![])),
            },
            ServerFrame::Response {
                id: 2,
                result: Ok(RpcResponse::Jobs(vec![])),
            },
            ServerFrame::Response {
                id: 3,
                result: Ok(RpcResponse::RollbackTags(vec![])),
            },
            ServerFrame::Response {
                id: 4,
                result: Ok(RpcResponse::Backups(vec![])),
            },
            ServerFrame::Response {
                id: 5,
                result: Ok(RpcResponse::Tasks(vec![])),
            },
            ServerFrame::Response {
                id: 6,
                result: Ok(RpcResponse::Steps(vec![])),
            },
            ServerFrame::Response {
                id: 7,
                result: Ok(RpcResponse::Deployments(vec![])),
            },
            ServerFrame::Response {
                id: 8,
                result: Ok(RpcResponse::UpdatePlan(Box::new(UpdatePlan {
                    project: "alpha".into(),
                    branch: "main".into(),
                    deployed_sha: Some("abc1234".into()),
                    current_sha: "abc1234".into(),
                    target_sha: "def5678".into(),
                    target_ref: "origin/main".into(),
                    commits: vec![],
                    changed_files: vec![],
                    migrations_changed: false,
                    compose_changed: false,
                    caddy_changed: false,
                    manifest_changed: false,
                    env_changes: vec![],
                    env_validation_errors: vec![],
                    pending_steps: vec![],
                    warnings: vec![],
                }))),
            },
        ];
        for f in frames {
            let json = serde_json::to_string(&f).expect("must serialize cleanly");
            let _: ServerFrame = serde_json::from_str(&json).expect("must deserialize cleanly");
        }
    }
}
