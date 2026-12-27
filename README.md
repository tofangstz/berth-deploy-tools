# berth-deploy-tools

Multi-project Docker Compose deployment daemon, Ratatui TUI, and scriptable CLI for Ubuntu servers.

Replaces per-repo deploy scripts, `tmux`, `crontab`, and `nano` with a single Rust binary registered as `berth` (with `berth-deploy` alias):

- **Ubuntu `systemd` daemon** (`User=berth`, `SupplementaryGroups=docker`) over `/run/berth-deploy-tools/daemon.sock` — deploys survive SSH disconnects and live logs auto-reattach.
- **Ratatui TUI** — project switcher sidebar, live color-coded dashboard, smooth scrollable log viewer (mouse wheel, `PgUp`/`PgDn`, `j`/`k`, follow-tail `G`, `/` search, `w` wrap, `y` OSC 52 clipboard copy, `m` mouse-capture toggle), schema-aware `.env` editor (grouped, secret masking, `g` random secret regen, enum cycler, `p` bulk paste, diff preview), cyber-red `[6] Radar` CVE HUD, and onboarding wizard.
- **Radar CVE Monitoring** — continuous production-only Trivy scanning (`trivy image` + `trivy fs --include-dev-deps=false`, never `devDependencies`), CISA KEV + FIRST EPSS enrichment, deduped Telegram/webhook alerts, optional `POST /api/internal/radar` webapp banner push, manual & opt-in KEV grace-window Caddy `503` maintenance mode, and a disabled-by-default ephemeral loopback cyber-red Web HUD (`berth-deploy radar ui`).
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

Then run `berth` (or `berth-deploy`) to launch the TUI!

## CLI Commands

```bash
berth                                 # Launch Ratatui TUI (alias: berth-deploy)
berth --update                        # Self-update binary from GitHub Releases (alias: berth self-update)
berth --doctor                        # Run local diagnostics (or: berth doctor --json)
berth --uninstall [--yes]             # Remove installed binary, symlinks, and systemd unit (keeps data)
berth validate [path]                 # Offline check of deploy.jsonc + deploy/steps/*.jsonc
berth schema all --out-dir DIR        # Export JSON Schemas from Rust types
berth status [project] [--json]       # Show server & project status (deployed SHA, commits behind)
berth plan <project> [--to <sha>] [--json] # Preview commits, .env changes, migrations & steps
berth history <project>               # Show deployed SHA history and rollbacks
berth add <git-url> [--deploy-key]
berth env-set <project> KEY=VAL ...
berth update <project> [--to <sha>] [--force-rebuild] [--skip-radar]
berth apply <project>
berth rollback <project> [--tag <sha>]
berth backup <project> [--volumes] [--offsite]
berth verify <project> [backup-file]
berth restore <project> <backup-file>
berth offsite-test [project]
berth recover --passphrase <pass> [--project <name>]
berth cert <project> <dir>
berth pgweb <project> [--ttl-minutes 60] [--stop]
berth radar scan [path] [--no-image] [--lockfile FILE] [--image REF] [--json]
berth radar check <project> [--no-push]
berth radar status [project] [--json]
berth radar maintenance <project> <on|off> [--reason "..."]
berth radar cancel-maintenance <project>
berth radar ui [--ttl-minutes 60] [--stop]
berth steps <project> [--list]
berth task <project> [task] [--arg k=v] [--flag name]
berth logs [project] [--job <id>]
berth reload-caddy
```

## TUI Keybindings

- `1`–`6`: Switch tabs (`Dashboard`, `Logs`, `.env Editor`, `Jobs`, `Backups & Ops`, `Radar`)
- `[` / `]` (or click sidebar): Switch active project
- `a`: Onboard new compatible repository (runs preflight schema + Compose validation)
- **Logs tab:** Mouse wheel / `j`/`k` / `PgUp`/`PgDn` scroll, `G` follow tail, `g` jump top, `/` search (`n`/`N`), `w` wrap, `y` copy via OSC 52, `m` toggle mouse capture for native terminal selection
- **.env Editor tab:** `Enter` edit or cycle enum, `g` generate secret, `v` reveal secrets, `p` bulk paste, `s` diff & atomic save
- **Dashboard tab:** `p` plan update, `u` preview plan & update, `U` force rebuild, `A` apply, `R` rollback, `b` backup, `V` verify, `S` run steps, `C` install certs, `P` toggle `pgweb`, `c` reload edge Caddy
- **Radar tab (`[6]`):** `j`/`k` scroll advisories, `r` run Trivy + KEV scan now, `m` toggle Caddy `503` maintenance mode, `x` cancel active KEV auto-maintenance countdown, `w` start/stop ephemeral loopback cyber-red Web HUD

## Local Git Hooks & Publishing Releases

Enable the local `pre-commit` (`cargo fmt --check`) and `pre-push` (`cargo clippy` + `cargo test`) hooks:

```bash
git config core.hooksPath .githooks
```

Publish a release binary manually (for `install.sh` / `berth --update`):

```bash
cargo build --release --bin berth-deploy
cp target/release/berth-deploy berth-deploy-linux-x86_64
gh release create v0.1.0 berth-deploy-linux-x86_64 schemas/v1/*.schema.json --generate-notes
```

## Project Contract (`deploy.jsonc`)

Compatible repositories include a `deploy.jsonc` at the repo root referencing:
`https://raw.githubusercontent.com/tofangstz/berth-deploy-tools/main/schemas/v1/deploy.schema.json`

Optional capabilities use explicit `"off"` or `"inherit"` unions so adding new services (Redis, RabbitMQ, workers) requires zero changes to `berth-deploy-tools`.

## Radar Configuration & Webapp Webhook Contract

Configure server-wide defaults in `server.jsonc` under `defaults.radar`, or override per project in `deploy.jsonc`:

```jsonc
"radar": {
  "schedule": "0 */6 * * *",
  "scan": {
    "images": ["app"],
    "prodLockfile": "pnpm-lock.yaml" // optional; scanned with --include-dev-deps=false
  },
  "thresholds": {
    "notify": 7.0,
    "banner": 8.0,
    "urgent": 9.0,
    "blockDeploy": 9.5,
    "autoMaintenanceOnKev": false,
    "maintenanceGraceMinutes": 20
  },
  "webhook": {
    "service": "app",
    "port": 3000,
    "path": "/api/internal/radar",
    "tokenEnv": "RADAR_TOKEN"
  },
  "ignoreFile": "deploy/radar-ignore.jsonc"
}
```

### Ignore File (`deploy/radar-ignore.jsonc`)

Every ignored advisory requires a non-empty `reason` and a mandatory `YYYY-MM-DD` `expiresAt` date (validated against `schemas/v1/radar-ignore.schema.json`). Expired entries stop suppressing alerts automatically.

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/tofangstz/berth-deploy-tools/main/schemas/v1/radar-ignore.schema.json",
  "schemaVersion": 1,
  "ignore": [
    {
      "id": "CVE-2026-12345",
      "package": "example-pkg",
      "reason": "Vulnerable parser path is unused in production",
      "expiresAt": "2027-01-15"
    }
  ]
}
```

### Optional Webapp Admin Banner Webhook (`POST /api/internal/radar`)

Any managed webapp can opt in to rendering its own admin security banner by accepting `POST /api/internal/radar` over the internal Docker bridge network with `Authorization: Bearer <RADAR_TOKEN>`:

```json
{
  "checkedAt": "2026-12-26T21:00:00Z",
  "maxScore": 9.4,
  "hasKev": true,
  "maintenanceActive": false,
  "advisories": [
    {
      "id": "CVE-2026-9999",
      "package": "openssl",
      "version": "3.1.0",
      "fixedIn": "3.1.4",
      "score": 9.4,
      "kev": true,
      "epss": 0.92,
      "source": "image:app"
    }
  ]
}
```

When all advisories above `thresholds.banner` resolve, Radar sends `advisories: []` so the webapp can clear its banner.

### Ephemeral Cyber-Red Web HUD (`berth-deploy radar ui`)

Disabled by default (zero open ports). Start on demand via `berth-deploy radar ui [--ttl-minutes 60]` or TUI `[6] -> [w]`, forward over SSH (`ssh -L <port>:127.0.0.1:<port> <server>`), and open the one-time token launch URL. Stop early with `berth-deploy radar ui --stop` or wait for the TTL to expire.
