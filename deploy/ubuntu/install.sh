#!/usr/bin/env bash
set -euo pipefail

# Ubuntu installer for berth-deploy-tools
# Usage:
#   sudo ./install.sh [path-to-berth-deploy-binary]
# If no binary path is passed, downloads the latest release from GitHub.

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0)" >&2
  exit 1
fi

REPO="tofangstz/berth-deploy-tools"
BIN_SRC="${1:-}"
INSTALL_BIN="/usr/local/bin/berth-deploy"
SYMLINK_BIN="/usr/local/bin/berth"
LEGACY_SYMLINK_BIN="/usr/local/bin/bdt"
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is not installed. Install Docker Engine + docker compose plugin first." >&2
  exit 1
fi

# 1. Create dedicated system user & group
if ! getent group berth >/dev/null; then
  groupadd --system berth
fi
if ! id -u berth >/dev/null 2>&1; then
  useradd --system --gid berth --home-dir /var/lib/berth-deploy-tools --shell /usr/sbin/nologin berth
fi
usermod -aG docker berth

# Add the invoking sudo user to `berth` so they can run `berth` without sudo.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  usermod -aG berth "${SUDO_USER}"
  echo "Added user '${SUDO_USER}' to group 'berth' (re-login or run 'newgrp berth' for socket access)."
fi

# 2. Install binary (atomic swap via .tmp to avoid ETXTBSY while daemon is running)
if [[ -n "${BIN_SRC}" ]]; then
  install -m 0755 "${BIN_SRC}" "${INSTALL_BIN}.tmp"
  mv "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
else
  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64) ASSET="berth-deploy-linux-x86_64" ;;
    aarch64|arm64) ASSET="berth-deploy-linux-aarch64" ;;
    *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;;
  esac
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  echo "Downloading ${URL}..."
  curl -fsSL "${URL}" -o "${INSTALL_BIN}.tmp"
  chmod 0755 "${INSTALL_BIN}.tmp"
  mv "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
fi
ln -sf "${INSTALL_BIN}" "${SYMLINK_BIN}"
# Clean up legacy `bdt` symlink only if it points to our installed binary.
if [[ -L "${LEGACY_SYMLINK_BIN}" ]]; then
  if [[ "$(readlink -f "${LEGACY_SYMLINK_BIN}" 2>/dev/null || true)" == "${INSTALL_BIN}" ]]; then
    rm -f "${LEGACY_SYMLINK_BIN}"
  fi
fi

# 3. Create directories & default config
install -d -o berth -g berth -m 0750 /etc/berth-deploy-tools /var/lib/berth-deploy-tools /srv/berth
if [[ ! -f /etc/berth-deploy-tools/server.jsonc ]]; then
  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/server.example.jsonc" ]]; then
    install -o berth -g berth -m 0640 "${SCRIPT_DIR}/server.example.jsonc" /etc/berth-deploy-tools/server.jsonc
  else
    cat <<'EOF' >/etc/berth-deploy-tools/server.jsonc
{
  "schemaVersion": 1
}
EOF
    chown berth:berth /etc/berth-deploy-tools/server.jsonc
    chmod 0640 /etc/berth-deploy-tools/server.jsonc
  fi
fi

# 4. Ensure shared external Docker network exists
docker network inspect berth_edge >/dev/null 2>&1 || docker network create berth_edge >/dev/null

# 5. Install and start/restart systemd unit
if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/berth-deploy-tools.service" ]]; then
  install -m 0644 "${SCRIPT_DIR}/berth-deploy-tools.service" /etc/systemd/system/berth-deploy-tools.service
else
  curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/deploy/ubuntu/berth-deploy-tools.service" \
    -o /etc/systemd/system/berth-deploy-tools.service
  chmod 0644 /etc/systemd/system/berth-deploy-tools.service
fi

systemctl daemon-reload
systemctl enable berth-deploy-tools.service
systemctl restart berth-deploy-tools.service

echo ""
echo "berth-deploy-tools installed and running!"
echo "  Check daemon: systemctl status berth-deploy-tools"
echo "  Launch TUI:   berth   (or: berth-deploy)"
echo "  Diagnostics:  berth --doctor"
echo "  Self-update:  sudo berth --update"
echo "  Config file:  /etc/berth-deploy-tools/server.jsonc"
