# berth-deploy-tools

Multi-project Docker Compose deployment daemon, Ratatui TUI, and scriptable CLI for Ubuntu servers.

Replaces per-repo deploy scripts, `tmux`, `crontab`, and `nano` with a single Rust binary (`berth-deploy` / `bdt`):

- **Ubuntu `systemd` daemon** (`User=berth`, `SupplementaryGroups=docker`) over `/run/berth-deploy-tools/daemon.sock` — deploys survive SSH disconnects and live logs auto-reattach.
- **Ratatui TUI** — project switcher sidebar, live color-coded dashboard, smooth scrollable log viewer (mouse wheel, `PgUp`/`PgDn`, `j`/`k`, follow-tail `G`, `/` search, `w` wrap, `y` OSC 52 clipboard copy, `m` mouse-capture toggle), schema-aware `.env` editor (grouped, secret masking, `g` random secret regen, enum cycler, `p` bulk paste, diff preview), and onboarding wizard.
- **Shared Edge Caddy** — manages one Caddy container on external network `berth_edge`, generates collision-free `<project>--<service>` Compose network overrides, and runs `caddy validate` in isolation before reloading.
- **Type-Safe JSONC Contracts** — `deploy.jsonc`, `deploy/steps/*.jsonc`, and `server.jsonc` validated against Rust-generated JSON Schemas (`schemas/v1/*.schema.json`).
- **Data Safety & Ops** — zero-downtime rollout & instant image-tag rollback, PostgreSQL + Docker volume + custom command backups, temp-DB backup verification (`verify`), pure-Rust S3 SigV4 off-site uploads + `age`-encrypted `.env`, disaster recovery (`recover`), X.509 certificate auto-discovery & validation (`cert`), dynamic loopback-port `pgweb`, internal cron scheduler, and hourly webhook/Telegram alerts.

## Quick Start (Ubuntu Server)

```bash
git clone https://github.com/tofangstz/berth-deploy-tools.git
cd berth-deploy-tools
cargo build --release --bin berth-deploy
sudo ./deploy/ubuntu/install.sh ./target/release/berth-deploy
```

Or install from GitHub Releases:

```bash
curl -fsSL https://raw.githubusercontent.com/tofangstz/berth-deploy-tools/main/deploy/ubuntu/install.sh | sudo bash
```

Then run `berth-deploy` (or `bdt`) to launch the TUI!

## CLI Commands

```bash
berth-deploy                          # Launch Ratatui TUI
berth-deploy validate [path]          # Offline check of deploy.jsonc + deploy/steps/*.jsonc
berth-deploy schema all --out-dir DIR # Export JSON Schemas from Rust types
berth-deploy status [project] [--json] # Show server & project status (deployed SHA, commits behind)
berth-deploy plan <project> [--to <sha>] [--json] # Preview commits, .env changes, migrations & steps
berth-deploy history <project>        # Show deployed SHA history and rollbacks
berth-deploy add <git-url> [--deploy-key]
berth-deploy env-set <project> KEY=VAL ...
berth-deploy update <project> [--to <sha>] [--force-rebuild]
berth-deploy apply <project>
berth-deploy rollback <project> [--tag <sha>]
berth-deploy backup <project> [--volumes] [--offsite]
berth-deploy verify <project> [backup-file]
berth-deploy restore <project> <backup-file>
berth-deploy offsite-test [project]
berth-deploy recover --passphrase <pass> [--project <name>]
berth-deploy cert <project> <dir>
berth-deploy pgweb <project> [--ttl-minutes 60] [--stop]
berth-deploy steps <project> [--list]
berth-deploy task <project> [task] [--arg k=v] [--flag name]
berth-deploy logs [project] [--job <id>]
berth-deploy reload-caddy
berth-deploy self-update
```

## TUI Keybindings

- `1`–`5`: Switch tabs (`Dashboard`, `Logs`, `.env Editor`, `Jobs`, `Backups & Ops`)
- `[` / `]` (or click sidebar): Switch active project
- `a`: Onboard new compatible repository (runs preflight schema + Compose validation)
- **Logs tab:** Mouse wheel / `j`/`k` / `PgUp`/`PgDn` scroll, `G` follow tail, `g` jump top, `/` search (`n`/`N`), `w` wrap, `y` copy via OSC 52, `m` toggle mouse capture for native terminal selection
- **.env Editor tab:** `Enter` edit or cycle enum, `g` generate secret, `v` reveal secrets, `p` bulk paste, `s` diff & atomic save
- **Dashboard tab:** `p` plan update, `u` preview plan & update, `U` force rebuild, `A` apply, `R` rollback, `b` backup, `V` verify, `S` run steps, `C` install certs, `P` toggle `pgweb`, `c` reload edge Caddy

## Local Git Hooks & Publishing Releases

Enable the local `pre-commit` (`cargo fmt --check`) and `pre-push` (`cargo clippy` + `cargo test`) hooks:

```bash
git config core.hooksPath .githooks
```

Publish a release binary manually (for `install.sh` / `berth-deploy self-update`):

```bash
cargo build --release --bin berth-deploy
cp target/release/berth-deploy berth-deploy-linux-x86_64
gh release create v0.1.0 berth-deploy-linux-x86_64 schemas/v1/*.schema.json --generate-notes
```

## Project Contract (`deploy.jsonc`)

Compatible repositories include a `deploy.jsonc` at the repo root referencing:
`https://raw.githubusercontent.com/tofangstz/berth-deploy-tools/main/schemas/v1/deploy.schema.json`

Optional capabilities use explicit `"off"` or `"inherit"` unions so adding new services (Redis, RabbitMQ, workers) requires zero changes to `berth-deploy-tools`.
