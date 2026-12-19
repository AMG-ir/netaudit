#!/usr/bin/env bash
# Builds an .rpm for Fedora / RHEL / CentOS / Rocky / AlmaLinux (noarch).
#
#   packaging/build-rpm.sh                 -> dist/netaudit-<version>-1.noarch.rpm
#   RELEASE=2 packaging/build-rpm.sh       (RPM release number, default: 1)
#   VERSION=1.0.1 packaging/build-rpm.sh   (default: version from pyproject.toml)
#   DIST_DIR=/some/dir packaging/build-rpm.sh   (default: ./dist)
#
# Needs rpmbuild (package "rpm-build"). Install the result with:
#   sudo dnf install ./dist/netaudit-<version>-1.noarch.rpm    (or: sudo rpm -Uvh ...)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
SPEC="$REPO/packaging/rpm/netaudit.spec"

command -v rpmbuild >/dev/null || { echo "[!] rpmbuild not found (run this on a Fedora/RHEL system: dnf install rpm-build)"; exit 1; }
[ -f "$SPEC" ] || { echo "[!] spec file not found: $SPEC"; exit 1; }

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/pyproject.toml" | head -1)}"
[ -n "$VERSION" ] || { echo "[!] could not read the version from pyproject.toml"; exit 1; }
PKGREL="${RELEASE:-1}"
EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"      # set it for reproducible output
DIST_DIR="${DIST_DIR:-$REPO/dist}"
NAME="netaudit-$VERSION"

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/src/$NAME"

# --- stage a clean source tree (never tests, caches or runtime output) -------
STAGE="$TOP/src/$NAME"
for f in "$REPO"/*.py; do install -m 0644 "$f" "$STAGE/$(basename "$f")"; done
install -d -m 0755 "$STAGE/web"
install -m 0644 "$REPO/web/index.html" "$STAGE/web/index.html"
install -m 0644 "$REPO/web/__init__.py" "$STAGE/web/__init__.py"
# the spec reuses the Debian wrapper scripts, man pages and systemd unit, so
# ship them in the tarball too
install -d -m 0755 "$STAGE/packaging/debian"
cp -a "$REPO"/packaging/debian/wrapper-netaudit* "$REPO"/packaging/debian/*.1 \
      "$REPO"/packaging/debian/netaudit-agent.service "$STAGE/packaging/debian/"
install -m 0644 "$REPO/README.md" "$REPO/CHANGELOG.md" "$REPO/SECURITY.md" "$REPO/LICENSE" "$STAGE/"

# deterministic tarball: fixed mtime/owner, sorted, gzip without name/mtime
GZIP=-n tar --format=gnu --sort=name --mtime="@${EPOCH}" --owner=0 --group=0 \
    --numeric-owner -czf "$TOP/SOURCES/$NAME.tar.gz" -C "$TOP/src" "$NAME"

# --- build -------------------------------------------------------------------
rpmbuild -bb --noclean \
    --define "_topdir $TOP" \
    --define "pkgver $VERSION" \
    --define "pkgrel $PKGREL" \
    --define "_sourcedir $TOP/SOURCES" \
    --define "dist %{nil}" \
    "$SPEC"

# --- publish -----------------------------------------------------------------
mkdir -p "$DIST_DIR"
BUILT="$(find "$TOP/RPMS" -name "netaudit-${VERSION}-${PKGREL}*.noarch.rpm" -print -quit)"
[ -n "$BUILT" ] || { echo "[!] rpmbuild finished but no .rpm was produced"; exit 1; }
cp -f "$BUILT" "$DIST_DIR/"
echo "[+] Built $DIST_DIR/$(basename "$BUILT")"
