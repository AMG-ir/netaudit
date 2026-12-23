#!/usr/bin/env bash
# NetAudit installer AND updater - this same script does both.
#
# Installs NetAudit into its own isolated virtual environment (so it never
# fights your system Python's packages, and uninstalling is just deleting a
# folder), then symlinks the `netaudit` command into /usr/local/bin so you
# can run it from anywhere - the same experience as installing any tool with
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
AGENT_LINK="/usr/local/bin/netaudit-agent"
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

# A directory existing - or even a bin/pip symlink being present - does NOT mean
# there is a usable venv: a previous failed/partial install can leave /opt/netaudit
# without a working pip, and the next step would fail with "bin/pip: No such file
# or directory" (seen on Arch). Probe the venv the only way that matters - can its
# python import pip?
if [ -x "$INSTALL_DIR/bin/python" ] && "$INSTALL_DIR/bin/python" -c 'import pip' >/dev/null 2>&1; then
    echo "[*] Existing install found at $INSTALL_DIR - updating in place ..."
else
    if [ -d "$INSTALL_DIR" ]; then
        # --clear wipes the target directory. Only do that if it really is (a broken)
        # venv - i.e. has pyvenv.cfg. If INSTALL_DIR points at some non-venv directory
        # (a typo, or a path with real data), refuse rather than destroy it.
        if [ -f "$INSTALL_DIR/pyvenv.cfg" ]; then
            echo "[!] $INSTALL_DIR is a broken virtual environment - recreating it ..."
            if ! python3 -m venv --clear "$INSTALL_DIR"; then
                echo "[!] 'python3 -m venv' failed - the venv module is probably missing."
                echo "    Debian/Ubuntu:  sudo apt install python3-venv"
                echo "    Fedora/RHEL:    sudo dnf install python3-pip"
                exit 1
            fi
        else
            echo "[!] $INSTALL_DIR exists but is not a virtual environment (no pyvenv.cfg)."
            echo "    Refusing to delete it to avoid destroying unrelated data."
            echo "    Move/remove it yourself, or point INSTALL_DIR elsewhere, then re-run."
            exit 1
        fi
    else
        if ! python3 -m venv "$INSTALL_DIR"; then
            echo "[!] 'python3 -m venv' failed - the venv module is probably missing."
            echo "    Debian/Ubuntu:  sudo apt install python3-venv"
            echo "    Fedora/RHEL:    sudo dnf install python3-pip"
            exit 1
        fi
    fi
    # Some distros ship venv without pip (no ensurepip / missing python3-venv).
    # Bootstrap pip explicitly so the installs below have something to run.
    if ! "$INSTALL_DIR/bin/python" -m pip --version >/dev/null 2>&1; then
        if ! "$INSTALL_DIR/bin/python" -m ensurepip --upgrade >/dev/null 2>&1; then
            echo "[!] The venv has no pip and 'ensurepip' failed (wheels stripped by the"
            echo "    distro). Install the system package that provides pip, then re-run:"
            echo "      Debian/Ubuntu:  sudo apt install python3-venv python3-pip"
            echo "      Fedora/RHEL:    sudo dnf install python3-pip"
            echo "      Arch:           sudo pacman -S python-pip"
            exit 1
        fi
    fi
fi

echo "[*] Installing NetAudit (with PDF report support) ..."
# Use `python -m pip`, not the bin/pip entry-point: the module form always targets
# this venv's interpreter and survives a broken/absent bin/pip script.
"$INSTALL_DIR/bin/python" -m pip install --upgrade pip -q
# --upgrade --force-reinstall matters for updates: pip's default behavior is
# to skip reinstalling a local package if the installed version string hasn't
# changed, even if the actual code has - which would silently make this
# script a no-op on update if nobody remembered to bump the version in
# pyproject.toml. Forcing it means re-running this script always picks up
# whatever is in the working tree right now, version bump or not.
"$INSTALL_DIR/bin/python" -m pip install --upgrade --force-reinstall --no-deps -q "$SCRIPT_DIR"
# Quote the whole path+extra: unquoted "$SCRIPT_DIR"[pdf] would be glob-expanded
# (a path containing [ ] or * would break, and the extra must reach pip verbatim).
"$INSTALL_DIR/bin/python" -m pip install -q "${SCRIPT_DIR}[pdf]"

echo "[*] Linking $BIN_LINK -> $INSTALL_DIR/bin/netaudit ..."
ln -sf "$INSTALL_DIR/bin/netaudit" "$BIN_LINK"
echo "[*] Linking $WEB_LINK -> $INSTALL_DIR/bin/netaudit-web ..."
ln -sf "$INSTALL_DIR/bin/netaudit-web" "$WEB_LINK"
echo "[*] Linking $AGENT_LINK -> $INSTALL_DIR/bin/netaudit-agent ..."
ln -sf "$INSTALL_DIR/bin/netaudit-agent" "$AGENT_LINK"

# Post-install smoke check: prove the entry point actually runs (catches a broken
# console-script or a module left out of py--modules) instead of only printing "Done".
if ! "$INSTALL_DIR/bin/netaudit" --version >/dev/null 2>&1; then
    echo "[!] Installed but 'netaudit --version' failed - the install is not usable."
    echo "    Run '$INSTALL_DIR/bin/netaudit --version' to see the error."
    exit 1
fi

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
echo "    To uninstall: sudo ./uninstall.sh (or just 'sudo rm -rf $INSTALL_DIR $BIN_LINK $WEB_LINK $AGENT_LINK')"
