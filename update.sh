#!/usr/bin/env bash
# Updates an existing NetAudit install to the latest version on GitHub.
#
# This is just a convenience wrapper around:
#   git pull
#   sudo ./install.sh
# (install.sh is also the updater - see its own comments. This script exists
# purely so updating is one command instead of two.)
#
# Usage, from inside your cloned netaudit directory:
#   ./update.sh
#
# Only works if you installed via 'git clone' in the first place. If you
# downloaded a zip or copied the files some other way, just grab the new
# files yourself and re-run: sudo ./install.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v git >/dev/null 2>&1; then
    echo "[!] 'git' not found. Install it, or update manually and re-run: sudo ./install.sh"
    exit 1
fi

# A plain `! -d .git` check wrongly rejects valid git worktrees and submodules,
# where .git is a FILE (a gitdir pointer) rather than a directory. Ask git itself.
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "[!] This doesn't look like a git clone (not inside a git work tree here)."
    echo "    Pull the latest files yourself, then run: sudo ./install.sh"
    exit 1
fi

echo "[*] Pulling latest changes ..."
# Deliberately run git as the invoking user, NOT root: git operations on a repo you
# cloned yourself shouldn't need root, and running git as root would leave root-owned
# files in a directory you otherwise own. If someone ran the WHOLE script with sudo
# (EUID 0), drop back to the original user for the pull so ownership stays correct.
if [ "$(id -u)" -eq 0 ]; then
    echo "[!] update.sh should be run WITHOUT sudo (it calls sudo for install itself)."
    if [ -n "${SUDO_USER:-}" ] && command -v sudo >/dev/null 2>&1; then
        echo "[*] Re-running 'git pull' as $SUDO_USER to avoid root-owned git files ..."
        sudo -u "$SUDO_USER" git pull --ff-only
    else
        git pull --ff-only
    fi
else
    git pull --ff-only
fi

echo "[*] Reinstalling (this needs root - you may be asked for your password) ..."
if [ "$(id -u)" -eq 0 ]; then
    bash "$SCRIPT_DIR/install.sh"
else
    sudo bash "$SCRIPT_DIR/install.sh"
fi

echo "[+] Updated. Try: netaudit --help"
