#!/usr/bin/env bash
#
# Install Sumud as a launchd service on macOS.
#
# Installs Sumud, sets up directories, installs the launchd plist, and loads it
# so the service starts now and at every boot.
#
# Usage:
#   sudo ./install.sh [INTERFACE]
#
# INTERFACE is the capture interface (default: en0, typically Wi-Fi). List your
# interfaces with:  sumud interfaces
#
set -euo pipefail

INTERFACE="${1:-en0}"
PLIST_SRC="$(dirname "$0")/com.sumud.service.plist"
PLIST_DST="/Library/LaunchDaemons/com.sumud.service.plist"
DATA_DIR="/usr/local/var/sumud"
LOG_DIR="/usr/local/var/log"

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (sudo ./install.sh)" >&2
    exit 1
fi

echo ">> Installing Sumud (interface: ${INTERFACE})"

# 1. Install Sumud if not present.
if ! command -v sumud >/dev/null 2>&1; then
    echo ">> Installing sumud via pip"
    python3 -m pip install --upgrade "sumud[live,web]"
fi
SUMUD_BIN="$(command -v sumud)"
echo ">> sumud binary: ${SUMUD_BIN}"

# 2. Create data and log directories.
mkdir -p "${DATA_DIR}" "${LOG_DIR}"

# 3. Install the plist, substituting interface and binary path.
echo ">> Installing launchd plist: ${PLIST_DST}"
sed -e "s|<string>en0</string>|<string>${INTERFACE}</string>|" \
    -e "s|/usr/local/bin/sumud|${SUMUD_BIN}|" \
    "${PLIST_SRC}" > "${PLIST_DST}"
chown root:wheel "${PLIST_DST}"
chmod 644 "${PLIST_DST}"

# 4. Load (or reload) the service.
echo ">> Loading service"
launchctl unload "${PLIST_DST}" 2>/dev/null || true
launchctl load "${PLIST_DST}"

echo ""
echo ">> Done. Sumud is running as a launchd service."
echo "   Logs:    tail -f ${LOG_DIR}/sumud.log"
echo "   Stop:    sudo launchctl unload ${PLIST_DST}"
echo "   Dashboard: http://127.0.0.1:8000/"
