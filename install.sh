#!/usr/bin/env bash
# NetAudit installer.
#
# Installs NetAudit into its own isolated virtual environment (so it never
# fights your system Python's packages), then symlinks the `netaudit` command
# into /usr/local/bin so you can run it from anywhere - the same experience
# as installing nmap with your package manager.
#
# Usage:
#   sudo ./install.sh
#
# After installing:
#   netaudit --help
#   netaudit 192.168.1.0/24 --all
set -euo pipefail

INSTALL_DIR="/opt/netaudit"
BIN_LINK="/usr/local/bin/netaudit"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This needs root, to write to $INSTALL_DIR and $BIN_LINK."
    echo "    Re-run as: sudo ./install.sh"
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found. Install Python 3.8+ first, then re-run this script."
    exit 1
fi

echo "[*] Creating a virtual environment at $INSTALL_DIR ..."
python3 -m venv "$INSTALL_DIR"

echo "[*] Installing NetAudit (with PDF report support) ..."
"$INSTALL_DIR/bin/pip" install --upgrade pip -q
"$INSTALL_DIR/bin/pip" install -q "$SCRIPT_DIR"[pdf]

echo "[*] Linking $BIN_LINK -> $INSTALL_DIR/bin/netaudit ..."
ln -sf "$INSTALL_DIR/bin/netaudit" "$BIN_LINK"

echo "[*] Checking optional system tools used by --check-shares ..."
for tool in smbclient showmount; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "    '$tool' not found. Not required to install NetAudit itself - only needed"
        echo "    if you use --check-shares. Install it yourself later, or let NetAudit do"
        echo "    it on demand with --auto-install-tools (it will ask before installing)."
    fi
done

echo
echo "[+] Done. 'netaudit' is now available system-wide. Try:"
echo "      netaudit --help"
echo "      netaudit 192.168.1.0/24 --all"
echo
echo "    To uninstall: sudo ./uninstall.sh (or just 'sudo rm -rf $INSTALL_DIR $BIN_LINK')"
