use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::jsonc::parse_jsonc;
use crate::radar::{validate_radar_config, RadarConfig, RadarIgnoreFile};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Explicit `"off"` keyword used in unions so projects intentionally opt out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OffKeyword {
    Off,
}

/// Explicit `"inherit"` or `"off"` keyword for server-defaulted capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum InheritOrOffKeyword {
    Inherit,
    Off,
}

/// Either `"off"` or a concrete configuration object `T`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum OffOr<T> {
    Off(OffKeyword),
    Config(T),
}

impl<T> OffOr<T> {
    pub fn as_config(&self) -> Option<&T> {
        match self {
            Self::Off(_) => None,
            Self::Config(c) => Some(c),
        }
    }

    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off(_))
    }
}

/// Either `"inherit"` (use server.jsonc defaults), `"off"`, or a per-project override `T`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum InheritOrOff<T> {
    Keyword(InheritOrOffKeyword),
    Config(T),
}

impl<T> InheritOrOff<T> {
    pub fn inherit() -> Self {
        Self::Keyword(InheritOrOffKeyword::Inherit)
    }

    pub fn off() -> Self {
        Self::Keyword(InheritOrOffKeyword::Off)
    }

    pub fn is_off(&self) -> bool {
        matches!(self, Self::Keyword(InheritOrOffKeyword::Off))
    }

    pub fn is_inherit(&self) -> bool {
        matches!(self, Self::Keyword(InheritOrOffKeyword::Inherit))
    }

    pub fn as_config(&self) -> Option<&T> {
        match self {
            Self::Keyword(_) => None,
            Self::Config(c) => Some(c),
        }
    }
}

impl<T> Default for InheritOrOff<T> {
    fn default() -> Self {
        Self::inherit()
    }
}

/// Root project manifest (`deploy.jsonc`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    /// Optional JSON Schema URL for editor validation and autocomplete.
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Manifest schema version (currently 1).
    pub schema_version: u32,
    /// Core project identity and Compose settings.
    pub project: ProjectMeta,
    /// Rollout and image lifecycle settings.
    pub deploy: DeployConfig,
    /// Edge ingress & TLS settings (`"mode": "caddy"` or `"mode": "off"`).
    pub ingress: IngressConfig,
    /// Stateful storage backup & database integrations.
    pub storage: StorageConfig,
    /// Backup schedule, retention, and off-site S3 configuration.
    #[serde(default)]
    pub backups: BackupsConfig,
    /// Alert notifications (`"inherit"`, `"off"`, or per-project webhook/Telegram).
    #[serde(default = "default_inherit_notifications")]
    pub notifications: InheritOrOff<NotificationConfig>,
    /// Continuous post-deploy CVE monitoring (`"inherit"`, `"off"`, or per-project Radar config).
    #[serde(default = "default_inherit_radar")]
    pub radar: InheritOrOff<RadarConfig>,
    /// Typed `.env` variable schema.
    #[serde(default)]
    pub env: BTreeMap<String, EnvVarSpec>,
    /// Declarative operator and deploy-step tasks.
    #[serde(default)]
    pub tasks: BTreeMap<String, TaskSpec>,
}

fn default_inherit_notifications() -> InheritOrOff<NotificationConfig> {
    InheritOrOff::inherit()
}

fn default_inherit_radar() -> InheritOrOff<RadarConfig> {
    InheritOrOff::inherit()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectMeta {
    /// Unique lowercase slug for this project (used for container prefixes, Caddy sites, backups).
    pub name: String,
    /// Path to the production Docker Compose file relative to repo root.
    #[serde(default = "default_compose_file")]
    pub compose_file: String,
    /// Git branch tracked on this server.
    #[serde(default = "default_branch")]
    pub branch: String,
}

fn default_compose_file() -> String {
    "compose.prod.yaml".into()
}

fn default_branch() -> String {
    "main".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployConfig {
    /// Primary application service rolled out with zero-downtime scale-up/swap.
    pub rollout_service: String,
    /// One-shot Compose services (e.g. `migrate`, `storage-init`) run before swapping `rolloutService`.
    #[serde(default)]
    pub pre_start_jobs: Vec<String>,
    /// Extra environment variables passed to `docker compose build` (supports `{{git.shortSha}}`, `{{git.sha}}`).
    #[serde(default)]
    pub build_env: BTreeMap<String, String>,
    /// Number of tagged app images kept locally for instant rollback.
    #[serde(default = "default_keep_images")]
    pub keep_images: usize,
    /// Maximum seconds to wait for the new `rolloutService` container to become healthy.
    #[serde(default = "default_health_timeout_secs")]
    pub health_timeout_secs: u64,
}

fn default_keep_images() -> usize {
    3
}

fn default_health_timeout_secs() -> u64 {
    180
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum IngressConfig {
    /// Project has no HTTP ingress (worker, bot, internal service).
    Off {},
    /// Route traffic through the shared edge Caddy container.
    #[serde(rename_all = "camelCase")]
    Caddy {
        /// Compose services attached to the shared `berth_edge` network as `<project>--<service>`.
        expose: Vec<String>,
        /// Path to the project's Caddyfile template relative to repo root.
        caddy_template: String,
        /// Optional `.env` key controlling TLS mode (`auto` vs `files`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_mode_env: Option<String>,
        /// `.env` keys holding hostnames served by this project (used for certs, health checks, validation).
        #[serde(default)]
        domains: Vec<String>,
        /// HTTP(S) endpoints probed during post-deploy verification and hourly health monitoring.
        #[serde(default)]
        health_checks: Vec<HealthCheckSpec>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthCheckSpec {
    pub name: String,
    /// URL template supporting `{{ENV.<KEY>}}` interpolation.
    pub url: String,
    /// Expected HTTP status code (defaults to 200).
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
}

fn default_expected_status() -> u16 {
    200
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageConfig {
    /// Managed PostgreSQL integration (`"off"` or config object).
    pub postgres: OffOr<PostgresConfig>,
    /// Named Docker volumes archived as `.tar.gz` during volume backups.
    #[serde(default)]
    pub volumes: Vec<VolumeBackupSpec>,
    /// Optional custom dump/restore command hooks for other stateful services (Redis, RabbitMQ, Mongo, etc.).
    #[serde(default)]
    pub commands: Vec<CommandBackupSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PostgresConfig {
    pub service: String,
    pub user: String,
    pub database: String,
    /// Logical volume key in Compose (combined as `<project>_<volume>` when checking initialization).
    pub volume: String,
    /// `.env` variable containing the PostgreSQL password.
    pub password_env: String,
    /// Whether the `pgweb` profile service is available in this project's Compose file.
    #[serde(default)]
    pub pgweb: bool,
    /// Whether deploy step execution records are stored in Postgres `deploy_step` table.
    #[serde(default = "default_true")]
    pub step_ledger: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeBackupSpec {
    /// Short backup artifact prefix (e.g. `media` -> `vol-media-<stamp>.tar.gz`).
    pub name: String,
    /// Logical volume name in Compose (actual Docker volume `<project>_<volume>`).
    pub volume: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandBackupSpec {
    pub name: String,
    pub service: String,
    /// Command executed inside `service` writing backup bytes to stdout.
    pub dump_command: Vec<String>,
    /// Command executed inside `service` reading backup bytes from stdin.
    pub restore_command: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupsConfig {
    #[serde(default)]
    pub offsite: InheritOrOff<OffsiteConfig>,
    #[serde(default)]
    pub schedule: InheritOrOff<BackupScheduleConfig>,
    #[serde(default)]
    pub retention: InheritOrOff<RetentionConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OffsiteConfig {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub prefix: String,
    /// Env var name or literal access key (prefer server.jsonc or env indirection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_passphrase: Option<String>,
    #[serde(default = "default_true")]
    pub path_style: bool,
}

fn default_s3_region() -> String {
    "auto".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupScheduleConfig {
    /// 5-field cron expression for database backups (e.g. `"0 3 * * *"`).
    #[serde(default = "default_db_cron")]
    pub db_cron: String,
    /// 5-field cron expression for volume backups (e.g. `"0 4 * * 5"`).
    #[serde(default = "default_volume_cron")]
    pub volume_cron: String,
    /// 5-field cron expression for Sunday temp-DB restore verification (e.g. `"30 4 * * 0"`).
    #[serde(default = "default_verify_cron")]
    pub verify_cron: String,
}

fn default_db_cron() -> String {
    "0 3 * * *".into()
}
fn default_volume_cron() -> String {
    "0 4 * * 5".into()
}
fn default_verify_cron() -> String {
    "30 4 * * 0".into()
}

impl Default for BackupScheduleConfig {
    fn default() -> Self {
        Self {
            db_cron: default_db_cron(),
            volume_cron: default_volume_cron(),
            verify_cron: default_verify_cron(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default = "default_local_db_keep")]
    pub local_db_keep: usize,
    #[serde(default = "default_local_volume_keep")]
    pub local_volume_keep: usize,
    #[serde(default = "default_offsite_db_keep")]
    pub offsite_db_keep: usize,
    #[serde(default = "default_offsite_volume_keep")]
    pub offsite_volume_keep: usize,
}

fn default_local_db_keep() -> usize {
    14
}
fn default_local_volume_keep() -> usize {
    6
}
fn default_offsite_db_keep() -> usize {
    30
}
fn default_offsite_volume_keep() -> usize {
    8
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            local_db_keep: default_local_db_keep(),
            local_volume_keep: default_local_volume_keep(),
            offsite_db_keep: default_offsite_db_keep(),
            offsite_volume_keep: default_offsite_volume_keep(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NotificationConfig {
    /// Generic webhook URL (POST JSON `{text, project, severity, ...}`) OR Telegram Bot API URL.
    pub url: String,
    /// Optional Telegram chat ID (when set, sends Telegram `sendMessage` payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum EnvVarKind {
    Domain,
    Required,
    Url,
    Secret,
    Password,
    Enum,
    Int,
    Default,
    Optional,
    Registry,
    Derived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase")]
pub enum EnvScope {
    /// Changes dirty the applied fingerprint and require an Apply/redeploy.
    #[default]
    Stack,
    /// Only read by operational scripts/tasks; never triggers Apply needed.
    Script,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVarSpec {
    pub kind: EnvVarKind,
    #[serde(default)]
    pub scope: EnvScope,
    #[serde(default = "default_env_group")]
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Allowed values when `kind == "enum"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    /// Byte length for generated hex secrets when `kind == "secret"` (defaults to 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
    /// Minimum character length for `secret` or `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<usize>,
    /// Interpolation template when `kind == "derived"`, e.g. `"https://{{KEY}}@{{DOMAIN}}/1"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// If true, refuses auto-regeneration once project storage is initialized (e.g. `POSTGRES_PASSWORD`).
    #[serde(default)]
    pub immutable_after_init: bool,
    /// Override secret masking (auto-detected for `secret`/`password` and `*SECRET|PASSWORD|KEY|TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
}

fn default_env_group() -> String {
    "General".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum TaskValueKind {
    String,
    Email,
    Int,
    Bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskArgSpec {
    pub name: String,
    #[serde(default = "default_task_val_kind")]
    pub kind: TaskValueKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_task_val_kind() -> TaskValueKind {
    TaskValueKind::String
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskFlagSpec {
    pub kind: TaskValueKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum TaskRunSpec {
    /// `docker compose run --rm <service> <command...>`
    #[serde(rename_all = "camelCase")]
    ComposeRun {
        service: String,
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
    },
    /// `docker compose exec -T <service> <command...>`
    #[serde(rename_all = "camelCase")]
    ComposeExec {
        service: String,
        command: Vec<String>,
    },
    /// Execute parameterized psql SQL against the project's managed Postgres DB.
    #[serde(rename_all = "camelCase")]
    PostgresSql { sql: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskSpec {
    pub description: String,
    #[serde(default)]
    pub allow_in_steps: bool,
    #[serde(default)]
    pub args: Vec<TaskArgSpec>,
    #[serde(default)]
    pub flags: BTreeMap<String, TaskFlagSpec>,
    pub run: TaskRunSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl Manifest {
    /// Generate the JSON Schema for `deploy.jsonc`.
    pub fn json_schema() -> schemars::schema::RootSchema {
        schemars::schema_for!(Manifest)
    }

    /// Perform full semantic validation on the manifest and (optionally) verify referenced repo files exist.
    pub fn validate(&self, repo_root: Option<&Path>) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let slug_re = Regex::new(r"^[a-z0-9][a-z0-9-]{0,39}$").unwrap();
        let placeholder_re = Regex::new(r"\{\{([A-Z0-9_]+)\}\}").unwrap();
        let env_ref_re = Regex::new(r"\{\{ENV\.([A-Z0-9_]+)\}\}").unwrap();

        if self.schema_version != CURRENT_SCHEMA_VERSION {
            issues.push(ValidationIssue {
                path: "schemaVersion".into(),
                message: format!(
                    "unsupported schemaVersion {} (expected {})",
                    self.schema_version, CURRENT_SCHEMA_VERSION
                ),
            });
        }

        if !slug_re.is_match(&self.project.name) {
            issues.push(ValidationIssue {
                path: "project.name".into(),
                message: format!(
                    "invalid project slug '{}': must match ^[a-z0-9][a-z0-9-]{{0,39}}$",
                    self.project.name
                ),
            });
        }

        if self.project.compose_file.trim().is_empty() {
            issues.push(ValidationIssue {
                path: "project.composeFile".into(),
                message: "composeFile cannot be empty".into(),
            });
        } else if let Some(root) = repo_root {
            if !root.join(&self.project.compose_file).is_file() {
                issues.push(ValidationIssue {
                    path: "project.composeFile".into(),
                    message: format!("file not found: {}", self.project.compose_file),
                });
            }
        }

        if self.deploy.rollout_service.trim().is_empty() {
            issues.push(ValidationIssue {
                path: "deploy.rolloutService".into(),
                message: "rolloutService cannot be empty".into(),
            });
        }

        if self.deploy.keep_images == 0 {
            issues.push(ValidationIssue {
                path: "deploy.keepImages".into(),
                message: "keepImages must be at least 1".into(),
            });
        }

        if let IngressConfig::Caddy {
            expose,
            caddy_template,
            tls_mode_env,
            domains,
            health_checks,
        } = &self.ingress
        {
            if expose.is_empty() {
                issues.push(ValidationIssue {
                    path: "ingress.expose".into(),
                    message: "caddy ingress must expose at least one service".into(),
                });
            }
            if caddy_template.trim().is_empty() {
                issues.push(ValidationIssue {
                    path: "ingress.caddyTemplate".into(),
                    message: "caddyTemplate cannot be empty".into(),
                });
            } else if let Some(root) = repo_root {
                if !root.join(caddy_template).is_file() {
                    issues.push(ValidationIssue {
                        path: "ingress.caddyTemplate".into(),
                        message: format!("template file not found: {}", caddy_template),
                    });
                }
            }
            if let Some(tls_key) = tls_mode_env {
                if !self.env.contains_key(tls_key) {
                    issues.push(ValidationIssue {
                        path: "ingress.tlsModeEnv".into(),
                        message: format!("env key '{}' is not declared in env", tls_key),
                    });
                }
            }
            for domain_key in domains {
                if !self.env.contains_key(domain_key) {
                    issues.push(ValidationIssue {
                        path: "ingress.domains".into(),
                        message: format!("domain env key '{}' is not declared in env", domain_key),
                    });
                }
            }
            for (idx, hc) in health_checks.iter().enumerate() {
                for cap in env_ref_re.captures_iter(&hc.url) {
                    let var = &cap[1];
                    if !self.env.contains_key(var) {
                        issues.push(ValidationIssue {
                            path: format!("ingress.healthChecks[{}].url", idx),
                            message: format!("references undeclared env key '{}'", var),
                        });
                    }
                }
            }
        }

        if let Some(pg) = self.storage.postgres.as_config() {
            if !self.env.contains_key(&pg.password_env) {
                issues.push(ValidationIssue {
                    path: "storage.postgres.passwordEnv".into(),
                    message: format!("env key '{}' is not declared in env", pg.password_env),
                });
            }
        }

        let mut seen_vol_names = BTreeSet::new();
        for (idx, vol) in self.storage.volumes.iter().enumerate() {
            if !slug_re.is_match(&vol.name) {
                issues.push(ValidationIssue {
                    path: format!("storage.volumes[{}].name", idx),
                    message: format!("invalid volume backup name '{}'", vol.name),
                });
            }
            if !seen_vol_names.insert(&vol.name) {
                issues.push(ValidationIssue {
                    path: format!("storage.volumes[{}].name", idx),
                    message: format!("duplicate volume backup name '{}'", vol.name),
                });
            }
        }

        // Validate env var definitions + derived dependency graph
        let mut derived_deps: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (key, spec) in &self.env {
            match spec.kind {
                EnvVarKind::Enum => {
                    let vals = spec.values.as_deref().unwrap_or(&[]);
                    if vals.is_empty() {
                        issues.push(ValidationIssue {
                            path: format!("env.{}", key),
                            message: "kind 'enum' requires non-empty 'values'".into(),
                        });
                    }
                    if let Some(def) = &spec.default {
                        if !vals.iter().any(|v| v == def) {
                            issues.push(ValidationIssue {
                                path: format!("env.{}.default", key),
                                message: format!("default '{}' is not in enum values", def),
                            });
                        }
                    }
                }
                EnvVarKind::Default => {
                    if spec.default.as_deref().unwrap_or("").is_empty() {
                        issues.push(ValidationIssue {
                            path: format!("env.{}", key),
                            message: "kind 'default' requires a non-empty 'default' value".into(),
                        });
                    }
                }
                EnvVarKind::Int => {
                    if let Some(def) = spec.default.as_deref().filter(|d| !d.trim().is_empty()) {
                        match def.trim().parse::<i64>() {
                            Ok(n) if n >= 0 => {}
                            _ => issues.push(ValidationIssue {
                                path: format!("env.{}.default", key),
                                message: format!(
                                    "default '{}' must be a non-negative integer",
                                    def
                                ),
                            }),
                        }
                    }
                }
                EnvVarKind::Derived => {
                    let Some(tmpl) = &spec.template else {
                        issues.push(ValidationIssue {
                            path: format!("env.{}", key),
                            message: "kind 'derived' requires 'template'".into(),
                        });
                        continue;
                    };
                    let mut deps = Vec::new();
                    for cap in placeholder_re.captures_iter(tmpl) {
                        let dep = cap[1].to_string();
                        if !self.env.contains_key(&dep) {
                            issues.push(ValidationIssue {
                                path: format!("env.{}.template", key),
                                message: format!("references undeclared env key '{}'", dep),
                            });
                        } else {
                            deps.push(dep);
                        }
                    }
                    derived_deps.insert(key.as_str(), deps);
                }
                _ => {}
            }
        }

        // Cycle check on derived env variables
        for start in derived_deps.keys() {
            let mut visiting = BTreeSet::new();
            if has_derived_cycle(start, &derived_deps, &mut visiting) {
                issues.push(ValidationIssue {
                    path: format!("env.{}", start),
                    message: "circular dependency detected in derived template".into(),
                });
            }
        }

        // Validate tasks
        for (name, task) in &self.tasks {
            if task.description.trim().is_empty() {
                issues.push(ValidationIssue {
                    path: format!("tasks.{}.description", name),
                    message: "task description cannot be empty".into(),
                });
            }
            match &task.run {
                TaskRunSpec::ComposeRun {
                    service, command, ..
                }
                | TaskRunSpec::ComposeExec { service, command } => {
                    if service.trim().is_empty() || command.is_empty() {
                        issues.push(ValidationIssue {
                            path: format!("tasks.{}.run", name),
                            message: "compose task requires non-empty service and command".into(),
                        });
                    }
                }
                TaskRunSpec::PostgresSql { sql } => {
                    if self.storage.postgres.is_off() {
                        issues.push(ValidationIssue {
                            path: format!("tasks.{}.run", name),
                            message: "postgresSql task requires storage.postgres to be enabled"
                                .into(),
                        });
                    }
                    if sql.trim().is_empty() {
                        issues.push(ValidationIssue {
                            path: format!("tasks.{}.run.sql", name),
                            message: "sql cannot be empty".into(),
                        });
                    }
                }
            }
        }

        // Validate Radar config and optional ignore file
        if let Some(radar_cfg) = self.radar.as_config() {
            issues.extend(validate_radar_config(radar_cfg, &self.env));
            if let Some(root) = repo_root {
                if let Some(lockfile) = radar_cfg
                    .scan
                    .prod_lockfile
                    .as_deref()
                    .filter(|p| !p.trim().is_empty())
                {
                    if !root.join(lockfile).is_file() {
                        issues.push(ValidationIssue {
                            path: "radar.scan.prodLockfile".into(),
                            message: format!("lockfile not found: {}", lockfile),
                        });
                    }
                }
                if let Some(ignore_rel) = radar_cfg
                    .ignore_file
                    .as_deref()
                    .filter(|p| !p.trim().is_empty())
                {
                    let ignore_path = root.join(ignore_rel);
                    if ignore_path.is_file() {
                        match std::fs::read_to_string(&ignore_path) {
                            Ok(raw) => match parse_jsonc::<RadarIgnoreFile>(&raw) {
                                Ok(parsed) => issues.extend(parsed.validate(ignore_rel)),
                                Err(err) => issues.push(ValidationIssue {
                                    path: ignore_rel.into(),
                                    message: format!("failed to parse JSONC: {}", err),
                                }),
                            },
                            Err(err) => issues.push(ValidationIssue {
                                path: ignore_rel.into(),
                                message: format!("could not read ignore file: {}", err),
                            }),
                        }
                    }
                }
            }
        } else if self.radar.is_inherit() {
            if let Some(root) = repo_root {
                let default_ignore = "deploy/radar-ignore.jsonc";
                let ignore_path = root.join(default_ignore);
                if ignore_path.is_file() {
                    match std::fs::read_to_string(&ignore_path) {
                        Ok(raw) => match parse_jsonc::<RadarIgnoreFile>(&raw) {
                            Ok(parsed) => issues.extend(parsed.validate(default_ignore)),
                            Err(err) => issues.push(ValidationIssue {
                                path: default_ignore.into(),
                                message: format!("failed to parse JSONC: {}", err),
                            }),
                        },
                        Err(err) => issues.push(ValidationIssue {
                            path: default_ignore.into(),
                            message: format!("could not read ignore file: {}", err),
                        }),
                    }
                }
            }
        }

        issues
    }
}

fn has_derived_cycle(
    node: &str,
    graph: &BTreeMap<&str, Vec<String>>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    if !visiting.insert(node.to_string()) {
        return true;
    }
    if let Some(deps) = graph.get(node) {
        for dep in deps {
            if has_derived_cycle(dep, graph, visiting) {
                return true;
            }
        }
    }
    visiting.remove(node);
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc::parse_jsonc;

    #[test]
    fn parses_and_validates_full_manifest() {
        let raw = r#"
        {
          "$schema": "https://raw.githubusercontent.com/tofangstz/berth-deploy-tools/main/schemas/v1/deploy.schema.json",
          "schemaVersion": 1,
          "project": {
            "name": "template-start",
            "composeFile": "compose.prod.yaml",
            "branch": "main"
          },
          "deploy": {
            "rolloutService": "app",
            "preStartJobs": ["migrate", "storage-init"],
            "buildEnv": { "APP_RELEASE": "{{git.shortSha}}" },
            "keepImages": 3
          },
          "ingress": {
            "mode": "caddy",
            "expose": ["app", "seaweedfs", "error-viewer"],
            "caddyTemplate": "deploy/Caddyfile.tmpl",
            "tlsModeEnv": "TLS_MODE",
            "domains": ["DOMAIN", "ERRORS_DOMAIN"],
            "healthChecks": [
              { "name": "Site", "url": "https://{{ENV.DOMAIN}}/healthz" }
            ]
          },
          "storage": {
            "postgres": {
              "service": "db",
              "user": "app",
              "database": "app",
              "volume": "pgdata",
              "passwordEnv": "POSTGRES_PASSWORD",
              "pgweb": true,
              "stepLedger": true
            },
            "volumes": [
              { "name": "media", "volume": "seaweedfs" }
            ]
          },
          "backups": {
            "offsite": "inherit",
            "schedule": "inherit"
          },
          "notifications": "inherit",
          "env": {
            "DOMAIN": { "kind": "domain", "group": "Core" },
            "ERRORS_DOMAIN": { "kind": "domain", "group": "Errors" },
            "TLS_MODE": { "kind": "enum", "values": ["auto", "files"], "default": "auto", "group": "Core" },
            "POSTGRES_PASSWORD": { "kind": "secret", "bytes": 32, "immutableAfterInit": true, "group": "Database" },
            "ERROR_VIEWER_PUBLIC_KEY": { "kind": "secret", "bytes": 16, "group": "Errors" },
            "SENTRY_DSN": { "kind": "derived", "template": "https://{{ERROR_VIEWER_PUBLIC_KEY}}@{{ERRORS_DOMAIN}}/1", "group": "Errors" }
          },
          "tasks": {
            "admin": {
              "description": "Promote user to admin",
              "allowInSteps": false,
              "args": [{ "name": "email", "kind": "email", "required": true }],
              "run": { "kind": "postgresSql", "sql": "update \"user\" set role = 'admin' where email = :'email';" }
            }
          }
        }
        "#;
        let m: Manifest = parse_jsonc(raw).unwrap();
        let issues = m.validate(None);
        assert!(issues.is_empty(), "unexpected issues: {:?}", issues);
    }

    #[test]
    fn rejects_off_postgres_with_sql_task() {
        let raw = r#"
        {
          "schemaVersion": 1,
          "project": { "name": "worker" },
          "deploy": { "rolloutService": "worker" },
          "ingress": { "mode": "off" },
          "storage": { "postgres": "off" },
          "tasks": {
            "bad": {
              "description": "sql",
              "run": { "kind": "postgresSql", "sql": "select 1;" }
            }
          }
        }
        "#;
        let m: Manifest = parse_jsonc(raw).unwrap();
        let issues = m.validate(None);
        assert!(issues.iter().any(|i| i.path == "tasks.bad.run"));
    }

    #[test]
    fn generates_json_schema() {
        let schema = Manifest::json_schema();
        let text = serde_json::to_string_pretty(&schema).unwrap();
        assert!(text.contains("schemaVersion"));
        assert!(text.contains("rolloutService"));
    }
}
