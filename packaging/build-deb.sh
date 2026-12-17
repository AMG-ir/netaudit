#!/usr/bin/env bash
# Builds a .deb for Debian / Ubuntu / Kali / Mint (architecture-independent).
#
#   packaging/build-deb.sh                 -> dist/netaudit_<version>_all.deb
#   DEB_MAINTAINER='Name <you@example.org>' packaging/build-deb.sh
#   VERSION=1.0.1 packaging/build-deb.sh   (default: version from pyproject.toml)
#   DIST_DIR=/some/dir packaging/build-deb.sh   (default: ./dist)
#
# Needs only dpkg-deb and gzip (no root, no fakeroot). Install the result with:
#   sudo apt install ./dist/netaudit_<version>_all.deb
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
DEB="$HERE/debian"

command -v dpkg-deb >/dev/null || { echo "[!] dpkg-deb not found (run this on Debian/Ubuntu)"; exit 1; }

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/pyproject.toml" | head -1)}"
[ -n "$VERSION" ] || { echo "[!] could not read the version from pyproject.toml"; exit 1; }
MAINTAINER="${DEB_MAINTAINER:-Matin Ghorbani <netaudit@users.noreply.github.com>}"
EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"      # set it for reproducible output
PKG="netaudit_${VERSION}_all"
DIST_DIR="${DIST_DIR:-$REPO/dist}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/$PKG"

install -d -m 0755 "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/usr/lib/netaudit/web" \
    "$ROOT/usr/share/doc/netaudit" "$ROOT/usr/share/man/man1" \
    "$ROOT/usr/lib/systemd/system"

# --- program files (every top-level module; never tests or caches) ---------
for f in "$REPO"/*.py; do
    install -m 0644 "$f" "$ROOT/usr/lib/netaudit/$(basename "$f")"
done
install -m 0644 "$REPO/web/index.html" "$ROOT/usr/lib/netaudit/web/index.html"
install -m 0644 "$REPO/web/__init__.py" "$ROOT/usr/lib/netaudit/web/__init__.py"

# --- commands ----------------------------------------------------------------
for cmd in netaudit netaudit-web netaudit-agent; do
    install -m 0755 "$DEB/wrapper-$cmd" "$ROOT/usr/bin/$cmd"
    gzip -9n -c "$DEB/$cmd.1" > "$ROOT/usr/share/man/man1/$cmd.1.gz"
    chmod 0644 "$ROOT/usr/share/man/man1/$cmd.1.gz"
done
install -m 0644 "$DEB/netaudit-agent.service" "$ROOT/usr/lib/systemd/system/netaudit-agent.service"

# --- docs --------------------------------------------------------------------
install -m 0644 "$DEB/copyright" "$ROOT/usr/share/doc/netaudit/copyright"
gzip -9n -c "$REPO/README.md" > "$ROOT/usr/share/doc/netaudit/README.md.gz"
{
    echo "netaudit ($VERSION) unstable; urgency=low"
    echo
    echo "  * Debian package built from the upstream source tree."
    echo
    echo " -- $MAINTAINER  $(date -R -d "@$EPOCH")"
} | gzip -9n > "$ROOT/usr/share/doc/netaudit/changelog.Debian.gz"
chmod 0644 "$ROOT"/usr/share/doc/netaudit/*

# --- control + maintainer scripts -------------------------------------------
SIZE="$(du -sk --exclude=DEBIAN "$ROOT" | cut -f1)"
sed -e "s|@VERSION@|$VERSION|" -e "s|@SIZE@|$SIZE|" -e "s|@MAINTAINER@|$MAINTAINER|" \
    "$DEB/control.in" > "$ROOT/DEBIAN/control"
for script in postinst prerm postrm; do
    install -m 0755 "$DEB/$script" "$ROOT/DEBIAN/$script"
done
( cd "$ROOT" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums )

# make every timestamp deterministic, then build
find "$ROOT" -exec touch -h -d "@$EPOCH" {} +
mkdir -p "$DIST_DIR"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$DIST_DIR/$PKG.deb" >/dev/null
echo "[+] Built $DIST_DIR/$PKG.deb"
