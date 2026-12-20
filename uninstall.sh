#!/usr/bin/env bash
# Removes what install.sh set up: the isolated venv and the /usr/local/bin symlink.
# Does NOT touch anything under your home directory (history file, telegram
# secrets file, generated reports) - remove those yourself if you want them gone:
#   ~/.netaudit_history.json
#   ~/.netaudit_telegram.json
#   ~/.local/state/netaudit/   (dashboard password, history; /var/lib/netaudit for root)
set -euo pipefail

INSTALL_DIR="/opt/netaudit"
BIN_LINK="/usr/local/bin/netaudit"
WEB_LINK="/usr/local/bin/netaudit-web"
AGENT_LINK="/usr/local/bin/netaudit-agent"

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This needs root. Re-run as: sudo ./uninstall.sh"
    exit 1
fi

if [ -L "$BIN_LINK" ] || [ -e "$BIN_LINK" ]; then
    echo "[*] Removing $BIN_LINK ..."
    rm -f "$BIN_LINK"
fi

if [ -L "$WEB_LINK" ] || [ -e "$WEB_LINK" ]; then
    echo "[*] Removing $WEB_LINK ..."
    rm -f "$WEB_LINK"
fi

if [ -L "$AGENT_LINK" ] || [ -e "$AGENT_LINK" ]; then
    echo "[*] Removing $AGENT_LINK ..."
    rm -f "$AGENT_LINK"
fi

if [ -d "$INSTALL_DIR" ]; then
    echo "[*] Removing $INSTALL_DIR ..."
    rm -rf "$INSTALL_DIR"
fi

echo "[+] NetAudit uninstalled."
