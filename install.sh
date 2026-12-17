#!/usr/bin/env bash
# NetAudit installer AND updater - this same script does both.
#
# Installs NetAudit into its own isolated virtual environment (so it never
# fights your system Python's packages, and uninstalling is just deleting a
# folder), then symlinks the `netaudit` command into /usr/local/bin so you
# can run it from anywhere - the same experience as installing nmap with
# your package manager.
#
# To UPDATE an existing install: pull the latest code, then just re-run this
# script - that's it, the same command does both jobs:
#   cd netaudit && git pull && sudo ./install.sh
# (or use ./update.sh, which does exactly that for you in one step)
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
WEB_LINK="/usr/local/bin/netaudit-web"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This needs root, to write to $INSTALL_DIR and $BIN_LINK."
    echo "    Re-run as: sudo ./install.sh"
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found. Install Python 3.9+ first, then re-run this script."
    exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "[!] Python 3.9 or newer is required (found: $(python3 --version 2>&1))."
    exit 1
fi

if [ -d "$INSTALL_DIR" ]; then
    echo "[*] Existing install found at $INSTALL_DIR - updating in place ..."
else
    echo "[*] Creating a virtual environment at $INSTALL_DIR ..."
    python3 -m venv "$INSTALL_DIR"
fi

echo "[*] Installing NetAudit (with PDF report support) ..."
"$INSTALL_DIR/bin/pip" install --upgrade pip -q
# --upgrade --force-reinstall matters for updates: pip's default behavior is
# to skip reinstalling a local package if the installed version string hasn't
# changed, even if the actual code has - which would silently make this
# script a no-op on update if nobody remembered to bump the version in
# pyproject.toml. Forcing it means re-running this script always picks up
# whatever is in the working tree right now, version bump or not.
"$INSTALL_DIR/bin/pip" install --upgrade --force-reinstall --no-deps -q "$SCRIPT_DIR"
"$INSTALL_DIR/bin/pip" install -q "$SCRIPT_DIR"[pdf]

echo "[*] Linking $BIN_LINK -> $INSTALL_DIR/bin/netaudit ..."
ln -sf "$INSTALL_DIR/bin/netaudit" "$BIN_LINK"
echo "[*] Linking $WEB_LINK -> $INSTALL_DIR/bin/netaudit-web ..."
ln -sf "$INSTALL_DIR/bin/netaudit-web" "$WEB_LINK"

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
echo "    Dashboard (as a normal user, state is kept in ~/.local/state/netaudit):"
echo "      netaudit-web --set-password && netaudit-web"
echo
echo "    To uninstall: sudo ./uninstall.sh (or just 'sudo rm -rf $INSTALL_DIR $BIN_LINK $WEB_LINK')"
