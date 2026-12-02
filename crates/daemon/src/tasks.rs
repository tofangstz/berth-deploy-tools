use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Result};
use berth_core::manifest::{Manifest, TaskRunSpec};
use berth_core::step::validate_task_inputs;
use serde_json::Value;

use crate::compose::{compose_cmd, run_streaming, run_streaming_with_stdin};
use crate::logs::JobLogWriter;

/// Execute a manifest-declared task after strict input validation.
pub async fn run_task(
    repo_path: &Path,
    manifest: &Manifest,
    override_path: Option<&Path>,
    task_name: &str,
    args: &BTreeMap<String, Value>,
    flags: &BTreeMap<String, Value>,
    log: &JobLogWriter,
) -> Result<()> {
    let Some(task) = manifest.tasks.get(task_name) else {
        bail!("unknown task '{}'", task_name);
    };

    let mut issues = Vec::new();
    validate_task_inputs(task_name, task, args, flags, &mut issues);
    if !issues.is_empty() {
        let joined = issues
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        bail!("invalid task arguments: {}", joined);
    }

    log.section(&format!("Running task '{}'", task_name));

    match &task.run {
        TaskRunSpec::ComposeRun {
            service,
            command,
            profile,
        } => {
            let mut cmd = compose_cmd(repo_path, manifest, override_path);
            if let Some(p) = profile {
                cmd.args(["--profile", p]);
            }
            cmd.args(["run", "--rm", service]);
            for part in command {
                cmd.arg(part);
            }
            append_cli_args_and_flags(&mut cmd, task, args, flags);
            run_streaming(&mut cmd, log).await?;
        }
        TaskRunSpec::ComposeExec { service, command } => {
            let mut cmd = compose_cmd(repo_path, manifest, override_path);
            cmd.args(["exec", "-T", service]);
            for part in command {
                cmd.arg(part);
            }
            append_cli_args_and_flags(&mut cmd, task, args, flags);
            run_streaming(&mut cmd, log).await?;
        }
        TaskRunSpec::PostgresSql { sql } => {
            let Some(pg) = manifest.storage.postgres.as_config() else {
                bail!(
                    "postgresSql task '{}' requires storage.postgres enabled",
                    task_name
                );
            };
            let mut cmd = compose_cmd(repo_path, manifest, override_path);
            cmd.args([
                "exec",
                "-T",
                &pg.service,
                "psql",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                &pg.user,
                "-d",
                &pg.database,
            ]);
            // Pass all args & flags via psql `-v name=value` and pipe SQL on stdin (`-f -`)
            // because psql only expands `:'name'` variables for stdin/script input, never `-c`.
            for (k, v) in args.iter().chain(flags.iter()) {
                let s = json_value_to_str(v);
                cmd.arg("-v").arg(format!("{}={}", k, s));
            }
            cmd.args(["-f", "-"]);
            run_streaming_with_stdin(&mut cmd, Some(sql.as_bytes()), log).await?;
        }
    }

    Ok(())
}

fn append_cli_args_and_flags(
    cmd: &mut tokio::process::Command,
    task: &berth_core::manifest::TaskSpec,
    args: &BTreeMap<String, Value>,
    flags: &BTreeMap<String, Value>,
) {
    for spec in &task.args {
        if let Some(v) = args.get(&spec.name) {
            cmd.arg(json_value_to_str(v));
        }
    }
    for (k, v) in flags {
        match v {
            Value::Bool(true) => {
                cmd.arg(format!("--{}", k));
            }
            Value::Bool(false) => {}
            other => {
                cmd.arg(format!("--{}", k)).arg(json_value_to_str(other));
            }
        }
    }
}

fn json_value_to_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}
