use std::collections::BTreeMap;
use std::path::Path;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::{Manifest, TaskSpec, TaskValueKind, ValidationIssue};

/// A committed one-shot deploy step (`deploy/steps/<yyyymmdd>-<hhmm>-<slug>.jsonc`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepFile {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Human-readable description of what this step changes and its impact.
    pub description: String,
    /// Ordered list of manifest tasks to invoke.
    pub run: Vec<StepInvocation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepInvocation {
    /// Name of a task declared in `deploy.jsonc` with `allowInSteps: true`.
    pub task: String,
    /// Positional/named task arguments.
    #[serde(default)]
    pub args: BTreeMap<String, Value>,
    /// Named task flags.
    #[serde(default)]
    pub flags: BTreeMap<String, Value>,
}

impl StepFile {
    pub fn json_schema() -> schemars::schema::RootSchema {
        schemars::schema_for!(StepFile)
    }

    pub fn validate(&self, step_name: &str, manifest: &Manifest) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if self.description.trim().is_empty() {
            issues.push(ValidationIssue {
                path: format!("{}:description", step_name),
                message: "step description cannot be empty".into(),
            });
        }
        if self.run.is_empty() {
            issues.push(ValidationIssue {
                path: format!("{}:run", step_name),
                message: "step must contain at least one task invocation".into(),
            });
        }

        for (idx, inv) in self.run.iter().enumerate() {
            let prefix = format!("{}:run[{}]", step_name, idx);
            let Some(task) = manifest.tasks.get(&inv.task) else {
                issues.push(ValidationIssue {
                    path: format!("{}.task", prefix),
                    message: format!("unknown task '{}'", inv.task),
                });
                continue;
            };
            if !task.allow_in_steps {
                issues.push(ValidationIssue {
                    path: format!("{}.task", prefix),
                    message: format!("task '{}' has allowInSteps=false", inv.task),
                });
            }
            validate_task_inputs(&prefix, task, &inv.args, &inv.flags, &mut issues);
        }

        issues
    }
}

pub fn validate_step_filename(filename: &str) -> bool {
    let re = Regex::new(r"^\d{8}-\d{4}-[a-z0-9][a-z0-9-]*\.jsonc$").unwrap();
    re.is_match(filename)
}

/// Discover all `deploy/steps/*.jsonc` files in chronological filename order.
pub fn discover_step_files(repo_root: &Path) -> anyhow::Result<Vec<(String, std::path::PathBuf)>> {
    let dir = repo_root.join("deploy").join("steps");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".jsonc") {
            entries.push((name.to_string(), path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

pub fn validate_task_inputs(
    prefix: &str,
    task: &TaskSpec,
    args: &BTreeMap<String, Value>,
    flags: &BTreeMap<String, Value>,
    issues: &mut Vec<ValidationIssue>,
) {
    let declared_args: BTreeMap<&str, _> = task.args.iter().map(|a| (a.name.as_str(), a)).collect();

    for spec in &task.args {
        match args.get(&spec.name) {
            None if spec.required => {
                issues.push(ValidationIssue {
                    path: format!("{}.args.{}", prefix, spec.name),
                    message: "missing required argument".into(),
                });
            }
            Some(val) => {
                if let Err(msg) = validate_task_value(val, spec.kind) {
                    issues.push(ValidationIssue {
                        path: format!("{}.args.{}", prefix, spec.name),
                        message: msg,
                    });
                }
            }
            None => {}
        }
    }
    for key in args.keys() {
        if !declared_args.contains_key(key.as_str()) {
            issues.push(ValidationIssue {
                path: format!("{}.args.{}", prefix, key),
                message: format!("unknown argument '{}'", key),
            });
        }
    }

    for (key, val) in flags {
        match task.flags.get(key) {
            None => {
                issues.push(ValidationIssue {
                    path: format!("{}.flags.{}", prefix, key),
                    message: format!("unknown flag '{}'", key),
                });
            }
            Some(spec) => {
                if let Err(msg) = validate_task_value(val, spec.kind) {
                    issues.push(ValidationIssue {
                        path: format!("{}.flags.{}", prefix, key),
                        message: msg,
                    });
                }
            }
        }
    }
}

pub fn validate_task_value(val: &Value, kind: TaskValueKind) -> Result<(), String> {
    match kind {
        TaskValueKind::String => match val.as_str() {
            Some(s) if !s.trim().is_empty() => Ok(()),
            _ => Err("expected non-empty string".into()),
        },
        TaskValueKind::Email => match val.as_str() {
            Some(s) if is_valid_email(s) => Ok(()),
            _ => Err("expected valid email address".into()),
        },
        TaskValueKind::Int => {
            if val.is_i64() || val.is_u64() {
                Ok(())
            } else {
                Err("expected integer".into())
            }
        }
        TaskValueKind::Bool => {
            if val.is_boolean() {
                Ok(())
            } else {
                Err("expected boolean".into())
            }
        }
    }
}

pub fn is_valid_email(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc::parse_jsonc;

    fn sample_manifest() -> Manifest {
        parse_jsonc(
            r#"{
              "schemaVersion": 1,
              "project": { "name": "demo" },
              "deploy": { "rolloutService": "app" },
              "ingress": { "mode": "off" },
              "storage": { "postgres": "off" },
              "tasks": {
                "seed:notes": {
                  "description": "Load sample notes",
                  "allowInSteps": true,
                  "flags": {
                    "replace": { "kind": "bool" },
                    "owner": { "kind": "email" }
                  },
                  "run": { "kind": "composeRun", "service": "app", "command": ["node", "seed.mjs"] }
                },
                "manual-only": {
                  "description": "Manual op",
                  "allowInSteps": false,
                  "run": { "kind": "composeRun", "service": "app", "command": ["echo", "hi"] }
                }
              }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn validates_step_against_manifest() {
        let m = sample_manifest();
        let step: StepFile = parse_jsonc(
            r#"{
              "description": "Seed notes",
              "run": [{ "task": "seed:notes", "flags": { "replace": true, "owner": "a@b.com" } }]
            }"#,
        )
        .unwrap();
        assert!(step.validate("20261202-1200-seed.jsonc", &m).is_empty());
    }

    #[test]
    fn rejects_disallowed_task_and_bad_flag_type() {
        let m = sample_manifest();
        let step: StepFile = parse_jsonc(
            r#"{
              "description": "Bad step",
              "run": [
                { "task": "manual-only" },
                { "task": "seed:notes", "flags": { "replace": "yes", "owner": "not-email" } }
              ]
            }"#,
        )
        .unwrap();
        let issues = step.validate("20261202-1200-bad.jsonc", &m);
        assert_eq!(issues.len(), 3);
    }

    #[test]
    fn validates_filename_format() {
        assert!(validate_step_filename("20261202-1430-seed-notes.jsonc"));
        assert!(!validate_step_filename("20261202-seed.jsonc"));
        assert!(!validate_step_filename("20261202-1430-Seed.jsonc"));
    }
}
