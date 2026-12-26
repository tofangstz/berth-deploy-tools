use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use croner::Cron;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::manifest::{EnvVarKind, EnvVarSpec, ValidationIssue, CURRENT_SCHEMA_VERSION};

/// Continuous post-deploy CVE monitoring configuration (`deploy.jsonc` `radar` block).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarConfig {
    /// 5-field cron expression for scheduled Radar scans (default `"0 */6 * * *"`).
    #[serde(default = "default_radar_schedule")]
    pub schedule: String,
    /// Production artifacts to scan (never devDependencies).
    #[serde(default)]
    pub scan: RadarScanConfig,
    /// Score thresholds and opt-in KEV maintenance guardrails.
    #[serde(default)]
    pub thresholds: RadarThresholds,
    /// Optional internal webhook pushed to the webapp so it can render its own admin banner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<RadarWebhookConfig>,
    /// Optional path (relative to repo root) to a JSONC ignore file with mandatory expiry dates.
    #[serde(default = "default_ignore_file")]
    pub ignore_file: Option<String>,
}

impl Default for RadarConfig {
    fn default() -> Self {
        Self {
            schedule: default_radar_schedule(),
            scan: RadarScanConfig::default(),
            thresholds: RadarThresholds::default(),
            webhook: None,
            ignore_file: default_ignore_file(),
        }
    }
}

fn default_radar_schedule() -> String {
    "0 */6 * * *".into()
}

fn default_ignore_file() -> Option<String> {
    Some("deploy/radar-ignore.jsonc".into())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarScanConfig {
    /// Compose services whose built/running images are scanned with `trivy image`.
    /// When empty, defaults to `[deploy.rolloutService]`.
    #[serde(default)]
    pub images: Vec<String>,
    /// Optional lockfile relative to repo root scanned with `trivy fs --include-dev-deps=false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_lockfile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarThresholds {
    /// Minimum CVSS score that triggers Telegram/webhook notification (default 7.0).
    #[serde(default = "default_notify_threshold")]
    pub notify: f32,
    /// Minimum CVSS score pushed to the optional webapp banner webhook (default 8.0).
    #[serde(default = "default_banner_threshold")]
    pub banner: f32,
    /// Minimum CVSS score treated as urgent critical (default 9.0).
    #[serde(default = "default_urgent_threshold")]
    pub urgent: f32,
    /// Optional CVSS score that blocks `berth-deploy update` unless `--skip-radar` is passed (default 9.5).
    #[serde(default = "default_block_deploy_threshold")]
    pub block_deploy: Option<f32>,
    /// Opt-in automatic Caddy 503 maintenance mode on critical KEV after grace countdown (default false).
    #[serde(default)]
    pub auto_maintenance_on_kev: bool,
    /// Cancelable grace period in minutes before automatic KEV maintenance flips Caddy to 503 (default 20).
    #[serde(default = "default_maintenance_grace_minutes")]
    pub maintenance_grace_minutes: u32,
}

impl Default for RadarThresholds {
    fn default() -> Self {
        Self {
            notify: default_notify_threshold(),
            banner: default_banner_threshold(),
            urgent: default_urgent_threshold(),
            block_deploy: default_block_deploy_threshold(),
            auto_maintenance_on_kev: false,
            maintenance_grace_minutes: default_maintenance_grace_minutes(),
        }
    }
}

fn default_notify_threshold() -> f32 {
    7.0
}
fn default_banner_threshold() -> f32 {
    8.0
}
fn default_urgent_threshold() -> f32 {
    9.0
}
fn default_block_deploy_threshold() -> Option<f32> {
    Some(9.5)
}
fn default_maintenance_grace_minutes() -> u32 {
    20
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarWebhookConfig {
    /// Compose service name whose container bridge IP receives the webhook (paired with `port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Container port for `service` (e.g. 3000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Explicit webhook URL (alternative to `service` + `port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Path appended when using `service` + `port` (default `"/api/internal/radar"`).
    #[serde(default = "default_webhook_path")]
    pub path: String,
    /// `.env` secret key sent as `Authorization: Bearer <value>` (default `"RADAR_TOKEN"`).
    #[serde(default = "default_webhook_token_env")]
    pub token_env: String,
}

fn default_webhook_path() -> String {
    "/api/internal/radar".into()
}

fn default_webhook_token_env() -> String {
    "RADAR_TOKEN".into()
}

/// Per-project CVE ignore file (`deploy/radar-ignore.jsonc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarIgnoreFile {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default = "default_ignore_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub ignore: Vec<RadarIgnoreEntry>,
}

fn default_ignore_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

impl RadarIgnoreFile {
    pub fn json_schema() -> schemars::schema::RootSchema {
        schemars::schema_for!(RadarIgnoreFile)
    }

    pub fn validate(&self, file_label: &str) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let id_re =
            Regex::new(r"(?i)^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$")
                .unwrap();

        if self.schema_version != CURRENT_SCHEMA_VERSION {
            issues.push(ValidationIssue {
                path: format!("{}.schemaVersion", file_label),
                message: format!(
                    "unsupported schemaVersion {} (expected {})",
                    self.schema_version, CURRENT_SCHEMA_VERSION
                ),
            });
        }

        for (idx, entry) in self.ignore.iter().enumerate() {
            let prefix = format!("{}.ignore[{}]", file_label, idx);
            if !id_re.is_match(entry.id.trim()) {
                issues.push(ValidationIssue {
                    path: format!("{}.id", prefix),
                    message: format!(
                        "invalid advisory id '{}': must match CVE-YYYY-NNNN+ or GHSA-xxxx-xxxx-xxxx",
                        entry.id
                    ),
                });
            }
            if entry.reason.trim().is_empty() {
                issues.push(ValidationIssue {
                    path: format!("{}.reason", prefix),
                    message: "ignore entry must include a non-empty reason".into(),
                });
            }
            if NaiveDate::parse_from_str(entry.expires_at.trim(), "%Y-%m-%d").is_err() {
                issues.push(ValidationIssue {
                    path: format!("{}.expiresAt", prefix),
                    message: format!(
                        "invalid expiresAt '{}': must be YYYY-MM-DD",
                        entry.expires_at
                    ),
                });
            }
        }

        issues
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadarIgnoreEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub reason: String,
    /// Mandatory expiry date (`YYYY-MM-DD`). Expired entries automatically stop suppressing alerts.
    pub expires_at: String,
}

impl RadarIgnoreEntry {
    pub fn matches(&self, advisory_id: &str, package: &str) -> bool {
        if !self.id.eq_ignore_ascii_case(advisory_id) {
            return false;
        }
        match self.package.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => p.eq_ignore_ascii_case(package),
            _ => true,
        }
    }

    pub fn is_expired_on(&self, today: NaiveDate) -> bool {
        match NaiveDate::parse_from_str(self.expires_at.trim(), "%Y-%m-%d") {
            Ok(exp) => exp < today,
            Err(_) => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarAdvisory {
    pub id: String,
    pub package: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    pub score: f32,
    pub severity: String,
    pub kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarReport {
    pub project: String,
    pub checked_at: DateTime<Utc>,
    pub max_score: f32,
    pub has_kev: bool,
    pub maintenance_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_grace_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub scanner_warnings: Vec<String>,
    #[serde(default)]
    pub advisories: Vec<RadarAdvisory>,
    #[serde(default)]
    pub ignored_count: usize,
    #[serde(default)]
    pub expired_ignores: Vec<RadarIgnoreEntry>,
}

/// Sanitized payload pushed to an opt-in webapp webhook (`POST /api/internal/radar`).
/// Never includes arbitrary URLs or HTML.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarWebhookPayload {
    pub checked_at: DateTime<Utc>,
    pub max_score: f32,
    pub has_kev: bool,
    pub maintenance_active: bool,
    pub advisories: Vec<RadarWebhookAdvisory>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarWebhookAdvisory {
    pub id: String,
    pub package: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    pub score: f32,
    pub kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    pub source: String,
}

impl From<&RadarAdvisory> for RadarWebhookAdvisory {
    fn from(a: &RadarAdvisory) -> Self {
        Self {
            id: a.id.clone(),
            package: a.package.clone(),
            version: a.version.clone(),
            fixed_in: a.fixed_in.clone(),
            score: a.score,
            kev: a.kev,
            epss: a.epss,
            source: a.source.clone(),
        }
    }
}

/// Information about the active ephemeral loopback cyber-red Radar Web UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarUiSessionInfo {
    /// Base loopback URL (`http://127.0.0.1:<port>`).
    pub url: String,
    pub port: u16,
    /// One-time launch URL with `?token=...` (only returned immediately on StartRadarUi; never persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    /// Suggested SSH port-forward command for operators accessing from a workstation.
    pub ssh_tunnel_hint: String,
    pub expires_at: DateTime<Utc>,
}

/// Validate a `RadarConfig` block against `manifest.env` declarations.
pub fn validate_radar_config(
    cfg: &RadarConfig,
    env: &BTreeMap<String, EnvVarSpec>,
) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();

    if Cron::new(cfg.schedule.trim()).parse().is_err() {
        issues.push(ValidationIssue {
            path: "radar.schedule".into(),
            message: format!("invalid cron expression '{}'", cfg.schedule),
        });
    }

    let check_score = |name: &str, val: f32, out: &mut Vec<ValidationIssue>| {
        if !val.is_finite() || !(0.0..=10.0).contains(&val) {
            out.push(ValidationIssue {
                path: format!("radar.thresholds.{}", name),
                message: format!("threshold {} must be between 0.0 and 10.0", val),
            });
        }
    };
    check_score("notify", cfg.thresholds.notify, &mut issues);
    check_score("banner", cfg.thresholds.banner, &mut issues);
    check_score("urgent", cfg.thresholds.urgent, &mut issues);
    if let Some(block) = cfg.thresholds.block_deploy {
        check_score("blockDeploy", block, &mut issues);
    }

    if cfg.thresholds.maintenance_grace_minutes == 0
        || cfg.thresholds.maintenance_grace_minutes > 1440
    {
        issues.push(ValidationIssue {
            path: "radar.thresholds.maintenanceGraceMinutes".into(),
            message: "maintenanceGraceMinutes must be between 1 and 1440".into(),
        });
    }

    if let Some(wh) = &cfg.webhook {
        let has_url = wh.url.as_deref().is_some_and(|u| !u.trim().is_empty());
        let has_svc = wh.service.as_deref().is_some_and(|s| !s.trim().is_empty())
            && wh.port.is_some_and(|p| p > 0);

        if !has_url && !has_svc {
            issues.push(ValidationIssue {
                path: "radar.webhook".into(),
                message: "webhook requires either 'url' or both 'service' and 'port'".into(),
            });
        }
        if let Some(url_str) = wh.url.as_deref().filter(|u| !u.trim().is_empty()) {
            match Url::parse(url_str) {
                Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
                _ => issues.push(ValidationIssue {
                    path: "radar.webhook.url".into(),
                    message: format!("invalid http(s) URL '{}'", url_str),
                }),
            }
        }
        if !wh.path.starts_with('/') {
            issues.push(ValidationIssue {
                path: "radar.webhook.path".into(),
                message: "webhook path must start with '/'".into(),
            });
        }
        match env.get(&wh.token_env) {
            None => issues.push(ValidationIssue {
                path: "radar.webhook.tokenEnv".into(),
                message: format!("env key '{}' is not declared in env", wh.token_env),
            }),
            Some(spec) if spec.kind != EnvVarKind::Secret => issues.push(ValidationIssue {
                path: "radar.webhook.tokenEnv".into(),
                message: format!(
                    "env key '{}' must have kind 'secret' for webhook Bearer auth",
                    wh.token_env
                ),
            }),
            Some(_) => {}
        }
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc::parse_jsonc;

    #[test]
    fn validates_ignore_file_entries() {
        let raw = r#"
        {
          "schemaVersion": 1,
          "ignore": [
            {
              "id": "CVE-2025-12345",
              "package": "lodash",
              "reason": "Not reachable in server route",
              "expiresAt": "2027-01-15"
            },
            {
              "id": "GHSA-abcd-ef12-3456",
              "reason": "Temporary mitigation in Caddy",
              "expiresAt": "2026-12-31"
            }
          ]
        }
        "#;
        let f: RadarIgnoreFile = parse_jsonc(raw).unwrap();
        let issues = f.validate("deploy/radar-ignore.jsonc");
        assert!(issues.is_empty(), "unexpected issues: {:?}", issues);
    }

    #[test]
    fn rejects_invalid_ignore_entries() {
        let raw = r#"
        {
          "schemaVersion": 1,
          "ignore": [
            {
              "id": "NOT-A-CVE",
              "reason": "",
              "expiresAt": "tomorrow"
            }
          ]
        }
        "#;
        let f: RadarIgnoreFile = parse_jsonc(raw).unwrap();
        let issues = f.validate("deploy/radar-ignore.jsonc");
        assert_eq!(issues.len(), 3);
    }

    #[test]
    fn validates_radar_config_thresholds_cron_and_webhook() {
        let mut env = BTreeMap::new();
        env.insert(
            "RADAR_TOKEN".into(),
            EnvVarSpec {
                kind: EnvVarKind::Secret,
                scope: Default::default(),
                group: "Security".into(),
                description: None,
                default: None,
                values: None,
                bytes: Some(32),
                min_length: None,
                template: None,
                immutable_after_init: false,
                sensitive: None,
                example: None,
            },
        );

        let good = RadarConfig {
            webhook: Some(RadarWebhookConfig {
                service: Some("app".into()),
                port: Some(3000),
                url: None,
                path: "/api/internal/radar".into(),
                token_env: "RADAR_TOKEN".into(),
            }),
            ..RadarConfig::default()
        };
        assert!(validate_radar_config(&good, &env).is_empty());

        let bad = RadarConfig {
            schedule: "not a cron".into(),
            thresholds: RadarThresholds {
                notify: 11.0,
                maintenance_grace_minutes: 0,
                ..RadarThresholds::default()
            },
            webhook: Some(RadarWebhookConfig {
                service: None,
                port: None,
                url: None,
                path: "no-leading-slash".into(),
                token_env: "MISSING_TOKEN".into(),
            }),
            ..RadarConfig::default()
        };
        let issues = validate_radar_config(&bad, &env);
        assert!(issues.iter().any(|i| i.path == "radar.schedule"));
        assert!(issues.iter().any(|i| i.path == "radar.thresholds.notify"));
        assert!(issues
            .iter()
            .any(|i| i.path == "radar.thresholds.maintenanceGraceMinutes"));
        assert!(issues.iter().any(|i| i.path == "radar.webhook"));
        assert!(issues.iter().any(|i| i.path == "radar.webhook.path"));
        assert!(issues.iter().any(|i| i.path == "radar.webhook.tokenEnv"));
    }
}
