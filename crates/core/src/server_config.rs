use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::manifest::{
    BackupScheduleConfig, NotificationConfig, OffsiteConfig, RetentionConfig,
    CURRENT_SCHEMA_VERSION,
};
use crate::radar::RadarConfig;

/// Server-wide configuration (`/etc/berth-deploy-tools/server.jsonc`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Directory where managed project repositories are cloned.
    #[serde(default = "default_projects_dir")]
    pub projects_dir: PathBuf,
    /// Directory storing SQLite DB, logs, caddy config/certs, local backups, and SSH deploy keys.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Unix domain socket path for client <-> daemon RPC.
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,
    /// Shared external Docker network connecting edge Caddy to exposed project services.
    #[serde(default = "default_edge_network")]
    pub edge_network: String,
    /// Docker image used for the shared edge Caddy container.
    #[serde(default = "default_caddy_image")]
    pub caddy_image: String,
    /// Container name for the shared edge Caddy instance.
    #[serde(default = "default_caddy_container")]
    pub caddy_container: String,
    /// Host HTTP port bound by shared edge Caddy (default 80).
    #[serde(default = "default_caddy_http_port")]
    pub caddy_http_port: u16,
    /// Host HTTPS port bound by shared edge Caddy (default 443).
    #[serde(default = "default_caddy_https_port")]
    pub caddy_https_port: u16,
    /// Loopback port range `[start, end]` used for ephemeral per-project `pgweb` instances.
    #[serde(default = "default_pgweb_port_range")]
    pub pgweb_port_range: (u16, u16),
    /// Path or binary name for Trivy vulnerability scanner (default `"trivy"`).
    #[serde(default = "default_trivy_bin")]
    pub trivy_bin: String,
    /// Loopback port range `[start, end]` used for the ephemeral cyber-red Radar Web UI.
    #[serde(default = "default_radar_ui_port_range")]
    pub radar_ui_port_range: (u16, u16),
    /// Server-wide defaults inherited by projects with `"inherit"`.
    #[serde(default)]
    pub defaults: ServerDefaults,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offsite: Option<OffsiteConfig>,
    #[serde(default)]
    pub schedule: BackupScheduleConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notifications: Option<NotificationConfig>,
    /// Server-wide default Radar CVE scanning config inherited by projects with `"radar": "inherit"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radar: Option<RadarConfig>,
    /// Alert when root filesystem usage meets or exceeds this percentage.
    #[serde(default = "default_disk_warn_percent")]
    pub disk_warn_percent: u8,
    /// Alert when a TLS certificate expires within this many days.
    #[serde(default = "default_cert_warn_days")]
    pub cert_warn_days: u32,
    /// Alert when a project's newest database backup is older than this many hours.
    #[serde(default = "default_backup_max_age_hours")]
    pub backup_max_age_hours: u64,
}

impl Default for ServerDefaults {
    fn default() -> Self {
        Self {
            offsite: None,
            schedule: BackupScheduleConfig::default(),
            retention: RetentionConfig::default(),
            notifications: None,
            radar: None,
            disk_warn_percent: default_disk_warn_percent(),
            cert_warn_days: default_cert_warn_days(),
            backup_max_age_hours: default_backup_max_age_hours(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            schema: None,
            schema_version: CURRENT_SCHEMA_VERSION,
            projects_dir: default_projects_dir(),
            data_dir: default_data_dir(),
            socket_path: default_socket_path(),
            edge_network: default_edge_network(),
            caddy_image: default_caddy_image(),
            caddy_container: default_caddy_container(),
            caddy_http_port: default_caddy_http_port(),
            caddy_https_port: default_caddy_https_port(),
            pgweb_port_range: default_pgweb_port_range(),
            trivy_bin: default_trivy_bin(),
            radar_ui_port_range: default_radar_ui_port_range(),
            defaults: ServerDefaults::default(),
        }
    }
}

impl ServerConfig {
    pub fn json_schema() -> schemars::schema::RootSchema {
        schemars::schema_for!(ServerConfig)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("state.db")
    }

    pub fn caddy_dir(&self) -> PathBuf {
        self.data_dir.join("caddy")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    pub fn ssh_dir(&self) -> PathBuf {
        self.data_dir.join("ssh")
    }

    pub fn radar_dir(&self) -> PathBuf {
        self.data_dir.join("radar")
    }

    pub fn project_dir(&self, name: &str) -> PathBuf {
        self.projects_dir.join(name)
    }
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}
fn default_projects_dir() -> PathBuf {
    PathBuf::from("/srv/berth")
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/berth-deploy-tools")
}
fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/berth-deploy-tools/daemon.sock")
}
fn default_edge_network() -> String {
    "berth_edge".into()
}
fn default_caddy_image() -> String {
    "caddy:2-alpine".into()
}
fn default_caddy_container() -> String {
    "berth-edge-caddy".into()
}
fn default_caddy_http_port() -> u16 {
    80
}
fn default_caddy_https_port() -> u16 {
    443
}
fn default_pgweb_port_range() -> (u16, u16) {
    (18081, 18180)
}
fn default_trivy_bin() -> String {
    "trivy".into()
}
fn default_radar_ui_port_range() -> (u16, u16) {
    (18181, 18190)
}
fn default_disk_warn_percent() -> u8 {
    85
}
fn default_cert_warn_days() -> u32 {
    30
}
fn default_backup_max_age_hours() -> u64 {
    36
}
