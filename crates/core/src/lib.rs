pub mod caddy_template;
pub mod envfile;
pub mod jsonc;
pub mod manifest;
pub mod radar;
pub mod rpc;
pub mod server_config;
pub mod step;

use std::path::Path;

use anyhow::{Context, Result};

use crate::jsonc::parse_jsonc;
use crate::manifest::{Manifest, ValidationIssue};
use crate::step::{discover_step_files, validate_step_filename, StepFile};

/// Load and validate `deploy.jsonc` plus all `deploy/steps/*.jsonc` in a repository.
pub fn validate_repository(repo_root: &Path) -> Result<(Manifest, Vec<ValidationIssue>)> {
    let manifest_path = repo_root.join("deploy.jsonc");
    let raw = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("could not read {}", manifest_path.display()))?;
    let manifest: Manifest = parse_jsonc(&raw)
        .with_context(|| format!("invalid JSONC in {}", manifest_path.display()))?;

    let mut issues = manifest.validate(Some(repo_root));

    for (name, path) in discover_step_files(repo_root)? {
        if !validate_step_filename(&name) {
            issues.push(ValidationIssue {
                path: format!("deploy/steps/{}", name),
                message: "filename must match <yyyymmdd>-<hhmm>-<slug>.jsonc".into(),
            });
        }
        let step_raw = std::fs::read_to_string(&path)
            .with_context(|| format!("could not read {}", path.display()))?;
        match parse_jsonc::<StepFile>(&step_raw) {
            Ok(step) => {
                issues.extend(step.validate(&name, &manifest));
            }
            Err(err) => {
                issues.push(ValidationIssue {
                    path: format!("deploy/steps/{}", name),
                    message: format!("failed to parse JSONC: {}", err),
                });
            }
        }
    }

    Ok((manifest, issues))
}
