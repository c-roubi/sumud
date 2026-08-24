#!/usr/bin/env bash
#
# Install Sumud as a systemd service on Linux.
#
# Creates a dedicated unprivileged user, installs Sumud, sets up the working
# directory, installs the systemd unit, and enables the service to start at
# boot and run continuously.
#
# Usage:
#   sudo ./install.sh [INTERFACE]
#
# INTERFACE is the network interface to capture on (default: eth0). List your
# interfaces with:  sumud interfaces
#
set -euo pipefail

INTERFACE="${1:-eth0}"
SERVICE_USER="sumud"
DATA_DIR="/var/lib/sumud"
UNIT_SRC="$(dirname "$0")/sumud.service"
UNIT_DST="/etc/systemd/system/sumud.service"

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (sudo ./install.sh)" >&2
    exit 1
fi

echo ">> Installing Sumud (interface: ${INTERFACE})"

# 1. Install Sumud system-wide, if not already present.
if ! command -v sumud >/dev/null 2>&1; then
    echo ">> Installing sumud via pip"
    python3 -m pip install --upgrade "sumud[live,web]"
fi
SUMUD_BIN="$(command -v sumud)"
echo ">> sumud binary: ${SUMUD_BIN}"

# 2. Create a dedicated system user with no login shell.
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
    echo ">> Creating system user: ${SERVICE_USER}"
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# 3. Create the working directory for the database.
echo ">> Creating data directory: ${DATA_DIR}"
mkdir -p "${DATA_DIR}"
chown "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}"

# 4. Install the unit file, substituting the interface and binary path.
echo ">> Installing systemd unit: ${UNIT_DST}"
sed -e "s|--interface eth0|--interface ${INTERFACE}|" \
    -e "s|/usr/local/bin/sumud|${SUMUD_BIN}|" \
    "${UNIT_SRC}" > "${UNIT_DST}"

# 5. Reload systemd, enable at boot, and start now.
echo ">> Enabling and starting service"
systemctl daemon-reload
systemctl enable sumud.service
systemctl restart sumud.service

echo ""
echo ">> Done. Sumud is running as a service."
echo "   Status:  systemctl status sumud"
echo "   Logs:    journalctl -u sumud -f"
echo "   Stop:    sudo systemctl stop sumud"
echo "   Dashboard: http://127.0.0.1:8000/"
