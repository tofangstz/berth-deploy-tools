mod cli_ops;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use berth_core::jsonc::parse_jsonc;
use berth_core::manifest::Manifest;
use berth_core::radar::RadarIgnoreFile;
use berth_core::rpc::{JobStatus, RpcEvent, RpcRequest, RpcResponse};
use berth_core::server_config::ServerConfig;
use berth_core::step::StepFile;
use berth_daemon::client::DaemonClient;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;
use tracing_subscriber::EnvFilter;

const DEFAULT_SERVER_CONFIG: &str = "/etc/berth-deploy-tools/server.jsonc";

#[derive(Parser, Debug)]
#[command(
    name = "berth",
    version,
    about = "Multi-project Docker Compose deployment daemon, Ratatui TUI, and CLI"
)]
struct Cli {
    /// Override daemon Unix socket path.
    #[arg(long, global = true, env = "BERTH_SOCKET")]
    socket: Option<PathBuf>,

    /// Path to server.jsonc (used by `daemon` and default socket resolution).
    #[arg(long, global = true, env = "BERTH_SERVER_CONFIG")]
    config: Option<PathBuf>,

    /// Check GitHub Releases and self-update the `berth` / `berth-deploy` binary.
    #[arg(long, conflicts_with_all = ["doctor", "uninstall"])]
    update: bool,

    /// Run local diagnostics (version, PATH, config, daemon, Docker, Git, Trivy).
    #[arg(long, conflicts_with_all = ["update", "uninstall"])]
    doctor: bool,

    /// Cleanly uninstall the `berth` / `berth-deploy` binary and symlinks (preserves config & data).
    #[arg(long, conflicts_with_all = ["update", "doctor"])]
    uninstall: bool,

    /// Skip confirmation prompt when used with `--uninstall`.
    #[arg(long, short = 'y', requires = "uninstall")]
    yes: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the background systemd daemon.
    Daemon,
    /// Validate a repository's deploy.jsonc and deploy/steps/*.jsonc offline.
    Validate {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Emit or export Rust-generated JSON Schemas (`deploy`, `step`, `server`, or `all`).
    Schema {
        #[arg(value_enum, default_value_t = SchemaTarget::Deploy)]
        target: SchemaTarget,
        #[arg(long, short)]
        out_dir: Option<PathBuf>,
    },
    /// Show server & projects status.
    Status {
        /// Optional single project name.
        project: Option<String>,
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Preview incoming commits, .env changes, migrations, and pending deploy steps before updating.
    Plan {
        project: String,
        /// Optional target commit SHA or ref instead of origin/<branch>.
        #[arg(long)]
        to: Option<String>,
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show deployment history (deployed SHAs, actions, and timestamps) for a project.
    History {
        project: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Onboard a compatible Git repository (validates deploy.jsonc before registering).
    Add {
        git_url: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        deploy_key: bool,
    },
    /// Remove a managed project.
    Remove {
        project: String,
        #[arg(long)]
        delete_files: bool,
    },
    /// Pull, build, zero-downtime rollout, sync edge Caddy, and run pending steps.
    Update {
        project: String,
        #[arg(long)]
        force_rebuild: bool,
        /// Optional target commit SHA or ref to deploy instead of origin/<branch>.
        #[arg(long)]
        to: Option<String>,
        /// Skip pre-rollout Radar CVE scan & deploy gate.
        #[arg(long)]
        skip_radar: bool,
    },
    /// Apply .env changes and re-sync shared edge Caddy without rebuilding.
    Apply { project: String },
    /// Roll back to a previous tagged image without rebuilding.
    Rollback {
        project: String,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Take a Postgres + optional volume backup (and upload off-site if configured).
    Backup {
        project: String,
        #[arg(long)]
        volumes: bool,
        #[arg(long)]
        offsite: bool,
    },
    /// Restore a local backup file (`db-*.dump` or `vol-*.tar.gz`).
    Restore {
        project: String,
        backup_file: String,
        #[arg(long)]
        skip_pre_backup: bool,
    },
    /// Verify a Postgres backup by restoring into a temporary database.
    Verify {
        project: String,
        backup_file: Option<String>,
    },
    /// Test off-site S3 write/list/read/delete permissions.
    OffsiteTest { project: Option<String> },
    /// Disaster recovery from off-site S3 bucket (decrypts env.age + restores newest backups).
    Recover {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, env = "BERTH_AGE_PASSPHRASE")]
        passphrase: String,
    },
    /// Install X.509 PEM certificates from a directory for `TLS_MODE=files`.
    Cert {
        project: String,
        source_dir: PathBuf,
    },
    /// Open ephemeral loopback pgweb for a project (or `--stop` to close).
    Pgweb {
        project: String,
        #[arg(long)]
        ttl_minutes: Option<u64>,
        #[arg(long)]
        no_backup: bool,
        #[arg(long)]
        stop: bool,
    },
    /// Run pending deploy steps (`deploy/steps/*.jsonc`).
    Steps {
        project: String,
        #[arg(long)]
        list: bool,
    },
    /// List or execute a manifest-declared task (`deploy.jsonc` -> `tasks`).
    Task {
        project: String,
        task: Option<String>,
        /// Extra arguments as `key=value` pairs.
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Extra flags as `flag` (bool true) or `flag=value`.
        #[arg(long = "flag")]
        flags: Vec<String>,
    },
    /// View job history or stream/print a job's log.
    Logs {
        project: Option<String>,
        #[arg(long)]
        job: Option<i64>,
    },
    /// Set one or more `.env` key=value pairs atomically.
    EnvSet {
        project: String,
        #[arg(required = true)]
        pairs: Vec<String>,
    },
    /// Continuous CVE monitoring, Caddy 503 maintenance mode, and ephemeral cyber-red Web HUD.
    Radar {
        #[command(subcommand)]
        action: RadarCommand,
    },
    /// Reload the shared edge Caddy container.
    ReloadCaddy,
    /// Run local diagnostics (same as `berth --doctor`; supports `--json`).
    Doctor {
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check GitHub Releases and self-update the `berth` / `berth-deploy` binary (same as `berth --update`).
    SelfUpdate,
}

#[derive(Subcommand, Debug)]
enum RadarCommand {
    /// Run a standalone local scan on a repository (no daemon required; great for agents & CI).
    Scan {
        /// Repository directory to scan (default: current directory).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Explicit Docker image reference(s) to scan with `trivy image` (repeatable).
        #[arg(long = "image")]
        images: Vec<String>,
        /// Production lockfile path relative to repo root (auto-detected if omitted).
        #[arg(long)]
        lockfile: Option<String>,
        /// Skip Docker image scanning (scan production lockfile only).
        #[arg(long)]
        no_image: bool,
        /// Override Trivy binary path (default: `trivy`).
        #[arg(long, env = "TRIVY_BIN")]
        trivy_bin: Option<String>,
        /// Output structured RadarReport JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a production-only Trivy + CISA KEV + EPSS scan now for a project (via daemon).
    Check {
        project: String,
        /// Skip pushing banner webhook to the target webapp.
        #[arg(long)]
        no_push: bool,
    },
    /// Show the latest Radar CVE status for one or all managed projects.
    Status {
        project: Option<String>,
        /// Output raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Toggle Caddy 503 maintenance mode for a project (keeps containers running).
    Maintenance {
        project: String,
        #[arg(value_enum)]
        mode: MaintenanceToggle,
        /// Internal reason recorded in state DB & Caddyfile comment (never shown publicly).
        #[arg(long)]
        reason: Option<String>,
    },
    /// Cancel a pending opt-in KEV auto-maintenance grace countdown.
    CancelMaintenance { project: String },
    /// Open or stop the ephemeral loopback cyber-red Radar Web Dashboard (disabled by default).
    Ui {
        /// Auto-close TTL in minutes (5..=240, default 60).
        #[arg(long)]
        ttl_minutes: Option<u64>,
        /// Stop the currently running ephemeral Radar Web Dashboard.
        #[arg(long)]
        stop: bool,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum MaintenanceToggle {
    On,
    Off,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum SchemaTarget {
    Deploy,
    Step,
    Server,
    RadarIgnore,
    All,
}

fn load_server_config(path: Option<&Path>) -> Result<ServerConfig> {
    let target = path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SERVER_CONFIG));
    if target.is_file() {
        let raw = std::fs::read_to_string(&target)
            .with_context(|| format!("failed to read {}", target.display()))?;
        parse_jsonc(&raw).with_context(|| format!("invalid JSONC in {}", target.display()))
    } else if path.is_some() {
        bail!("server config file not found: {}", target.display());
    } else {
        Ok(ServerConfig::default())
    }
}

fn resolve_socket(cli: &Cli) -> Result<PathBuf> {
    if let Some(s) = &cli.socket {
        return Ok(s.clone());
    }
    let cfg = load_server_config(cli.config.as_deref())?;
    Ok(cfg.socket_path)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if (cli.update || cli.doctor || cli.uninstall) && cli.command.is_some() {
        bail!("--update, --doctor, and --uninstall cannot be combined with a subcommand");
    }

    if cli.update {
        berth_daemon::self_update::perform_self_update_standalone(|line| println!("{}", line))
            .await?;
        return Ok(());
    }

    if cli.doctor {
        return cli_ops::run_doctor(cli.config.as_deref(), cli.socket.as_deref(), false).await;
    }

    if cli.uninstall {
        return cli_ops::run_uninstall(cli.yes);
    }

    match &cli.command {
        Some(Commands::Daemon) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();
            let mut cfg = load_server_config(cli.config.as_deref())?;
            if let Some(sock) = &cli.socket {
                cfg.socket_path = sock.clone();
            }
            return berth_daemon::server::run_daemon(cfg).await;
        }
        Some(Commands::Validate { path }) => {
            let (manifest, issues) = berth_core::validate_repository(path)?;
            if issues.is_empty() {
                println!(
                    "OK: '{}' (schema v{}, {} env vars, {} tasks)",
                    manifest.project.name,
                    manifest.schema_version,
                    manifest.env.len(),
                    manifest.tasks.len()
                );
                return Ok(());
            } else {
                for issue in &issues {
                    eprintln!("ERROR {}", issue);
                }
                bail!("validation failed with {} issue(s)", issues.len());
            }
        }
        Some(Commands::Schema { target, out_dir }) => {
            let emit = |name: &str, val: Value| -> Result<()> {
                let json = serde_json::to_string_pretty(&val)? + "\n";
                if let Some(dir) = out_dir {
                    std::fs::create_dir_all(dir)?;
                    let file = dir.join(format!("{}.schema.json", name));
                    std::fs::write(&file, json)?;
                    println!("Wrote {}", file.display());
                } else {
                    println!("{}", json);
                }
                Ok(())
            };
            match target {
                SchemaTarget::Deploy => {
                    emit("deploy", serde_json::to_value(Manifest::json_schema())?)?;
                }
                SchemaTarget::Step => {
                    emit("step", serde_json::to_value(StepFile::json_schema())?)?;
                }
                SchemaTarget::Server => {
                    emit("server", serde_json::to_value(ServerConfig::json_schema())?)?;
                }
                SchemaTarget::RadarIgnore => {
                    emit(
                        "radar-ignore",
                        serde_json::to_value(RadarIgnoreFile::json_schema())?,
                    )?;
                }
                SchemaTarget::All => {
                    emit("deploy", serde_json::to_value(Manifest::json_schema())?)?;
                    emit("step", serde_json::to_value(StepFile::json_schema())?)?;
                    emit("server", serde_json::to_value(ServerConfig::json_schema())?)?;
                    emit(
                        "radar-ignore",
                        serde_json::to_value(RadarIgnoreFile::json_schema())?,
                    )?;
                }
            }
            return Ok(());
        }
        Some(Commands::Radar {
            action:
                RadarCommand::Scan {
                    path,
                    images,
                    lockfile,
                    no_image,
                    trivy_bin,
                    json,
                },
        }) => {
            let cfg = load_server_config(cli.config.as_deref()).unwrap_or_default();
            let bin = trivy_bin.as_deref().unwrap_or(&cfg.trivy_bin);
            let cache_dir = std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
                .unwrap_or_else(std::env::temp_dir)
                .join("berth-deploy-tools")
                .join("radar");
            let report = berth_daemon::radar::scan_local_repo(
                path,
                bin,
                &cache_dir,
                images,
                lockfile.as_deref(),
                *no_image,
            )
            .await?;
            if *json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_radar_report(&report);
            }
            return Ok(());
        }
        Some(Commands::Doctor { json }) => {
            return cli_ops::run_doctor(cli.config.as_deref(), cli.socket.as_deref(), *json).await;
        }
        Some(Commands::SelfUpdate) => {
            berth_daemon::self_update::perform_self_update_standalone(|line| println!("{}", line))
                .await?;
            return Ok(());
        }
        None => {
            let sock = resolve_socket(&cli)?;
            return berth_tui::run_tui(sock).await;
        }
        _ => {}
    }

    // All remaining subcommands talk to the running daemon over the Unix socket.
    let sock = resolve_socket(&cli)?;
    let mut client = DaemonClient::connect(&sock).await?;

    match cli.command.unwrap() {
        Commands::Status { project, json } => {
            if let Some(p) = project {
                let RpcResponse::ProjectDetail(d) =
                    client.call(RpcRequest::GetProject { project: p }).await?
                else {
                    bail!("unexpected daemon response");
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&d)?);
                    return Ok(());
                }
                println!(
                    "Project: {}  branch={}  deployed={}  head={}  behind={}  pending_steps={}  env_errors={}  apply_needed={}",
                    d.summary.name,
                    d.summary.branch,
                    d.summary.deployed_sha.as_deref().unwrap_or("none"),
                    d.summary.current_sha.as_deref().unwrap_or("-"),
                    d.summary.incoming_commits,
                    d.summary.pending_steps,
                    d.summary.env_errors,
                    d.summary.env_apply_needed
                );
                for svc in &d.summary.services {
                    println!("  service {:<16} {} ({})", svc.name, svc.state, svc.health);
                }
                for hc in &d.summary.health_checks {
                    println!(
                        "  health  {:<16} {} ({})",
                        hc.name,
                        if hc.ok { "OK" } else { "FAIL" },
                        hc.url
                    );
                }
            } else {
                let RpcResponse::ServerStatus(st) = client.call(RpcRequest::ServerStatus).await?
                else {
                    bail!("unexpected daemon response");
                };
                let projs = match client.call(RpcRequest::ListProjects).await? {
                    RpcResponse::Projects(p) => p,
                    _ => Vec::new(),
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "server": st,
                            "projects": projs,
                        }))?
                    );
                    return Ok(());
                }
                println!(
                    "berth-deploy v{} | edge_caddy={} | disk={}% | projects={} | running_jobs={}",
                    st.version,
                    if st.edge_caddy_running { "UP" } else { "IDLE" },
                    st.disk_used_percent.unwrap_or(0),
                    st.project_count,
                    st.running_jobs
                );
                for p in projs {
                    println!(
                        "  - {:<20} deployed={:<8} behind={:<3} steps={:<2} services={} env_err={} apply_needed={}",
                        p.name,
                        p.deployed_sha.as_deref().unwrap_or("none"),
                        p.incoming_commits,
                        p.pending_steps,
                        p.services.len(),
                        p.env_errors,
                        p.env_apply_needed
                    );
                }
            }
        }
        Commands::Plan { project, to, json } => {
            let RpcResponse::UpdatePlan(plan) = client
                .call(RpcRequest::PlanUpdate {
                    project,
                    target_ref: to,
                })
                .await?
            else {
                bail!("unexpected daemon response");
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
                return Ok(());
            }
            println!(
                "Update plan for '{}' (branch: {})",
                plan.project, plan.branch
            );
            println!(
                "  Deployed: {}  ->  Target: {} ({})",
                plan.deployed_sha.as_deref().unwrap_or("(not deployed yet)"),
                plan.target_sha,
                plan.target_ref
            );
            if plan.commits.is_empty() {
                println!("  Commits:  already up to date");
            } else {
                println!("  Commits ({}):", plan.commits.len());
                for c in &plan.commits {
                    println!("    {}  {} ({})", c.short_sha, c.subject, c.author);
                }
            }
            let mut flags = Vec::new();
            if plan.migrations_changed {
                flags.push("migrations");
            }
            if plan.compose_changed {
                flags.push("compose/Dockerfile");
            }
            if plan.caddy_changed {
                flags.push("Caddyfile");
            }
            if plan.manifest_changed {
                flags.push("deploy.jsonc");
            }
            if !flags.is_empty() {
                println!("  Changed:  {}", flags.join(", "));
            }
            if !plan.env_changes.is_empty() {
                println!("  .env changes:");
                for ec in &plan.env_changes {
                    println!(
                        "    [{}] {}{}",
                        ec.change,
                        ec.key,
                        ec.description
                            .as_deref()
                            .map(|d| format!(" — {}", d))
                            .unwrap_or_default()
                    );
                }
            }
            if !plan.env_validation_errors.is_empty() {
                println!("  .env ERRORS (fix before updating):");
                for err in &plan.env_validation_errors {
                    println!("    ! {}: {}", err.key, err.message);
                }
            }
            if plan.pending_steps.is_empty() {
                println!("  Steps:    none pending");
            } else {
                println!("  Pending deploy steps ({}):", plan.pending_steps.len());
                for s in &plan.pending_steps {
                    println!(
                        "    - {} [{}]{} — {}",
                        s.name,
                        s.tasks.join(", "),
                        if s.has_replace_flag {
                            " [replace=true]"
                        } else {
                            ""
                        },
                        s.description
                    );
                }
            }
            for w in &plan.warnings {
                println!("  WARNING:  {}", w);
            }
        }
        Commands::History { project, limit } => {
            let RpcResponse::Deployments(deps) = client
                .call(RpcRequest::ListDeployments { project, limit })
                .await?
            else {
                bail!("unexpected daemon response");
            };
            if deps.is_empty() {
                println!("No deployments recorded yet.");
            } else {
                for d in deps {
                    let from_short = d
                        .from_sha
                        .as_deref()
                        .map(|s| s.chars().take(7).collect::<String>())
                        .unwrap_or_else(|| "none".into());
                    let to_short: String = if d.action == "rollback" {
                        d.to_sha.clone()
                    } else {
                        d.to_sha.chars().take(7).collect()
                    };
                    println!(
                        "#{:<4} {}  {:<10} {} -> {}  (job #{})",
                        d.id,
                        d.deployed_at.format("%Y-%m-%d %H:%M UTC"),
                        d.action,
                        from_short,
                        to_short,
                        d.job_id
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| "-".into())
                    );
                }
            }
        }
        Commands::Add {
            git_url,
            branch,
            name,
            deploy_key,
        } => {
            let RpcResponse::Ok { message } = client
                .call(RpcRequest::AddProject {
                    git_url,
                    branch,
                    name_override: name,
                    generate_deploy_key: deploy_key,
                })
                .await?
            else {
                bail!("unexpected response");
            };
            println!("{}", message);
        }
        Commands::Remove {
            project,
            delete_files,
        } => {
            let RpcResponse::Ok { message } = client
                .call(RpcRequest::RemoveProject {
                    project,
                    delete_files,
                })
                .await?
            else {
                bail!("unexpected response");
            };
            println!("{}", message);
        }
        Commands::Update {
            project,
            force_rebuild,
            to,
            skip_radar,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartUpdate {
                    project,
                    force_rebuild,
                    target_ref: to,
                    skip_radar,
                },
            )
            .await?;
        }
        Commands::Apply { project } => {
            run_and_stream_job(&mut client, RpcRequest::StartApply { project }).await?;
        }
        Commands::Rollback { project, tag } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartRollback {
                    project,
                    target_tag: tag,
                },
            )
            .await?;
        }
        Commands::Backup {
            project,
            volumes,
            offsite,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartBackup {
                    project,
                    include_volumes: volumes,
                    upload_offsite: offsite,
                },
            )
            .await?;
        }
        Commands::Restore {
            project,
            backup_file,
            skip_pre_backup,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartRestore {
                    project,
                    backup_file,
                    skip_pre_backup,
                },
            )
            .await?;
        }
        Commands::Verify {
            project,
            backup_file,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartVerify {
                    project,
                    backup_file,
                },
            )
            .await?;
        }
        Commands::OffsiteTest { project } => {
            run_and_stream_job(&mut client, RpcRequest::StartOffsiteTest { project }).await?;
        }
        Commands::Recover {
            project,
            passphrase,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartRecover {
                    project,
                    passphrase,
                },
            )
            .await?;
        }
        Commands::Cert {
            project,
            source_dir,
        } => {
            run_and_stream_job(
                &mut client,
                RpcRequest::StartCertInstall {
                    project,
                    source_dir: source_dir.to_string_lossy().to_string(),
                },
            )
            .await?;
        }
        Commands::Pgweb {
            project,
            ttl_minutes,
            no_backup,
            stop,
        } => {
            if stop {
                let RpcResponse::Ok { message } =
                    client.call(RpcRequest::StopPgweb { project }).await?
                else {
                    bail!("unexpected response");
                };
                println!("{}", message);
            } else {
                run_and_stream_job(
                    &mut client,
                    RpcRequest::StartPgweb {
                        project,
                        ttl_minutes,
                        no_backup,
                    },
                )
                .await?;
            }
        }
        Commands::Steps { project, list } => {
            if list {
                let RpcResponse::Steps(steps) =
                    client.call(RpcRequest::ListSteps { project }).await?
                else {
                    bail!("unexpected response");
                };
                for s in steps {
                    println!(
                        "{} {:<36} {}",
                        if s.applied_at.is_some() { "[x]" } else { "[ ]" },
                        s.name,
                        s.description
                    );
                }
            } else {
                run_and_stream_job(&mut client, RpcRequest::StartRunSteps { project }).await?;
            }
        }
        Commands::Task {
            project,
            task,
            args,
            flags,
        } => {
            let Some(task_name) = task else {
                let RpcResponse::Tasks(tasks) =
                    client.call(RpcRequest::ListTasks { project }).await?
                else {
                    bail!("unexpected response");
                };
                for t in tasks {
                    println!("  {:<18} {}", t.name, t.description);
                }
                return Ok(());
            };
            let mut arg_map = BTreeMap::new();
            for item in args {
                let (k, v) = item.split_once('=').context("expected --arg key=value")?;
                arg_map.insert(k.to_string(), parse_cli_value(v));
            }
            let mut flag_map = BTreeMap::new();
            for item in flags {
                if let Some((k, v)) = item.split_once('=') {
                    flag_map.insert(k.to_string(), parse_cli_value(v));
                } else {
                    flag_map.insert(item, Value::Bool(true));
                }
            }
            run_and_stream_job(
                &mut client,
                RpcRequest::StartRunTask {
                    project,
                    task: task_name,
                    args: arg_map,
                    flags: flag_map,
                },
            )
            .await?;
        }
        Commands::Logs { project, job } => {
            if let Some(job_id) = job {
                let _ = client.call(RpcRequest::SubscribeJob { job_id }).await?;
                client
                    .stream_events(|ev| match ev {
                        RpcEvent::JobLogLine { line, .. } => {
                            println!("{}", line);
                            true
                        }
                        RpcEvent::JobFinished {
                            status, summary, ..
                        } => {
                            println!("--- {} ({}) ---", status, summary);
                            false
                        }
                        _ => true,
                    })
                    .await?;
            } else {
                let RpcResponse::Jobs(jobs) = client
                    .call(RpcRequest::ListJobs { project, limit: 25 })
                    .await?
                else {
                    bail!("unexpected response");
                };
                for j in jobs {
                    println!(
                        "#{:<4} {:<16} {:<12} {:<10} {}  {}",
                        j.id,
                        j.project,
                        j.action,
                        j.status,
                        j.started_at.format("%Y-%m-%d %H:%M"),
                        j.summary
                    );
                }
            }
        }
        Commands::EnvSet { project, pairs } => {
            let RpcResponse::EnvSnapshot(snap) = client
                .call(RpcRequest::GetEnv {
                    project: project.clone(),
                })
                .await?
            else {
                bail!("unexpected response");
            };
            let mut map = snap.custom_values;
            for f in snap.fields {
                map.insert(f.key, f.value);
            }
            for pair in pairs {
                let (k, v) = pair.split_once('=').context("expected KEY=VALUE")?;
                map.insert(k.trim().to_string(), v.to_string());
            }
            let RpcResponse::EnvSaved { apply_needed, diff } = client
                .call(RpcRequest::SaveEnv {
                    project,
                    values: map,
                })
                .await?
            else {
                bail!("unexpected response");
            };
            println!(
                "Saved {} change(s). apply_needed={}",
                diff.len(),
                apply_needed
            );
        }
        Commands::Radar { action } => match action {
            RadarCommand::Scan { .. } => unreachable!(),
            RadarCommand::Check { project, no_push } => {
                run_and_stream_job(
                    &mut client,
                    RpcRequest::StartRadarScan {
                        project,
                        push_webhook: !no_push,
                    },
                )
                .await?;
            }
            RadarCommand::Status { project, json } => {
                let RpcResponse::RadarStatus(reports) =
                    client.call(RpcRequest::GetRadarStatus { project }).await?
                else {
                    bail!("unexpected daemon response");
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&reports)?);
                    return Ok(());
                }
                if reports.is_empty() {
                    println!("No projects registered.");
                } else {
                    for r in &reports {
                        print_radar_report(r);
                    }
                }
            }
            RadarCommand::Maintenance {
                project,
                mode,
                reason,
            } => {
                let enabled = matches!(mode, MaintenanceToggle::On);
                let RpcResponse::Ok { message } = client
                    .call(RpcRequest::SetMaintenance {
                        project,
                        enabled,
                        reason,
                    })
                    .await?
                else {
                    bail!("unexpected response");
                };
                println!("{}", message);
            }
            RadarCommand::CancelMaintenance { project } => {
                let RpcResponse::Ok { message } = client
                    .call(RpcRequest::CancelMaintenanceGrace { project })
                    .await?
                else {
                    bail!("unexpected response");
                };
                println!("{}", message);
            }
            RadarCommand::Ui { ttl_minutes, stop } => {
                if stop {
                    let RpcResponse::Ok { message } = client.call(RpcRequest::StopRadarUi).await?
                    else {
                        bail!("unexpected response");
                    };
                    println!("{}", message);
                } else {
                    let RpcResponse::RadarUiStatus(Some(info)) = client
                        .call(RpcRequest::StartRadarUi { ttl_minutes })
                        .await?
                    else {
                        bail!("unexpected response");
                    };
                    println!("Radar cyber-red Web HUD listening on {}", info.url);
                    if let Some(launch) = &info.launch_url {
                        println!("  Launch URL (one-time token): {}", launch);
                    }
                    println!("  SSH tunnel:                  {}", info.ssh_tunnel_hint);
                    println!(
                        "  Auto-closes at:              {}",
                        info.expires_at.format("%Y-%m-%d %H:%M UTC")
                    );
                    println!("  Stop early:                  berth radar ui --stop");
                }
            }
        },
        Commands::ReloadCaddy => {
            let RpcResponse::Ok { message } = client.call(RpcRequest::ReloadEdgeCaddy).await?
            else {
                bail!("unexpected response");
            };
            println!("{}", message);
        }
        Commands::Daemon
        | Commands::Validate { .. }
        | Commands::Schema { .. }
        | Commands::Doctor { .. }
        | Commands::SelfUpdate => unreachable!(),
    }

    Ok(())
}

async fn run_and_stream_job(client: &mut DaemonClient, req: RpcRequest) -> Result<()> {
    let RpcResponse::JobStarted {
        job_id,
        project,
        action,
    } = client.call(req).await?
    else {
        bail!("expected JobStarted response");
    };
    eprintln!("Job #{} started ({} on '{}')", job_id, action, project);
    let _ = client.call(RpcRequest::SubscribeJob { job_id }).await?;
    let mut final_status = JobStatus::Succeeded;
    let mut final_summary = String::new();
    client
        .stream_events(|ev| match ev {
            RpcEvent::JobLogLine { line, .. } => {
                println!("{}", line);
                true
            }
            RpcEvent::JobFinished {
                status, summary, ..
            } => {
                final_status = status;
                final_summary = summary;
                false
            }
            _ => true,
        })
        .await?;
    if final_status == JobStatus::Failed {
        bail!("job #{} failed: {}", job_id, final_summary);
    }
    eprintln!("Job #{} succeeded: {}", job_id, final_summary);
    Ok(())
}

fn parse_cli_value(raw: &str) -> Value {
    if raw == "true" {
        Value::Bool(true)
    } else if raw == "false" {
        Value::Bool(false)
    } else if let Ok(n) = raw.parse::<i64>() {
        Value::Number(n.into())
    } else {
        Value::String(raw.to_string())
    }
}

fn print_radar_report(r: &berth_core::radar::RadarReport) {
    println!(
        "Project: {}  max_cvss={:.1}  kev={}  advisories={}  ignored={}  maint_503={}  checked={}",
        r.project,
        r.max_score,
        if r.has_kev { "YES" } else { "no" },
        r.advisories.len(),
        r.ignored_count,
        if r.maintenance_active { "ON" } else { "off" },
        r.checked_at.format("%Y-%m-%d %H:%M UTC")
    );
    if let Some(until) = r.maintenance_grace_until {
        println!(
            "  ! KEV auto-maintenance countdown active until {} (cancel: berth radar cancel-maintenance {})",
            until.format("%Y-%m-%d %H:%M UTC"),
            r.project
        );
    }
    for a in &r.advisories {
        let kev = if a.kev { " [KEV]" } else { "" };
        let fix = a
            .fixed_in
            .as_deref()
            .map(|f| format!(" -> {}", f))
            .unwrap_or_default();
        println!(
            "  {:<19} {:>4.1}{}  {}@{}{}  ({})",
            a.id, a.score, kev, a.package, a.version, fix, a.source
        );
    }
    for w in &r.scanner_warnings {
        println!("  WARN: {}", w);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_top_level_flags() {
        let cli = Cli::try_parse_from(["berth", "--update"]).unwrap();
        assert!(cli.update);
        assert!(!cli.doctor);
        assert!(!cli.uninstall);
        assert!(cli.command.is_none());

        let cli = Cli::try_parse_from(["berth", "--doctor"]).unwrap();
        assert!(cli.doctor);
        assert!(!cli.update);

        let cli = Cli::try_parse_from(["berth", "doctor", "--json"]).unwrap();
        assert!(!cli.doctor);
        assert!(matches!(cli.command, Some(Commands::Doctor { json: true })));

        let cli = Cli::try_parse_from(["berth", "--uninstall", "--yes"]).unwrap();
        assert!(cli.uninstall);
        assert!(cli.yes);

        // Project `update` subcommand remains distinct from `--update`.
        let cli = Cli::try_parse_from(["berth", "update", "myapp"]).unwrap();
        assert!(!cli.update);
        assert!(matches!(
            cli.command,
            Some(Commands::Update { ref project, .. }) if project == "myapp"
        ));

        // Mutually exclusive top-level flags must fail parsing.
        assert!(Cli::try_parse_from(["berth", "--update", "--doctor"]).is_err());
        assert!(Cli::try_parse_from(["berth", "--update", "--uninstall"]).is_err());
        assert!(Cli::try_parse_from(["berth", "--yes"]).is_err());
    }
}
