#!/usr/bin/env bash
# Builds a .deb for Debian and Debian-based systems (architecture-independent).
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

command -v dpkg-deb >/dev/null || { echo "[!] dpkg-deb not found (run this on a Debian-based system)"; exit 1; }

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/pyproject.toml" | head -1)}"
[ -n "$VERSION" ] || { echo "[!] could not read the version from pyproject.toml"; exit 1; }
# Maintainer must be a real contact. Order of preference:
#   1. DEB_MAINTAINER env var (recommended for reproducible/official builds)
#   2. the git identity of this checkout
#   3. a reserved, obviously-placeholder address (example.invalid never resolves)
# The old hardcoded "netaudit@users.noreply.github.com" looked like a real contact
# but was fabricated, so it is no longer used as a silent default.
if [ -n "${DEB_MAINTAINER:-}" ]; then
    MAINTAINER="$DEB_MAINTAINER"
else
    _git_name="$(git -C "$REPO" config user.name 2>/dev/null || true)"
    _git_email="$(git -C "$REPO" config user.email 2>/dev/null || true)"
    if [ -n "$_git_name" ] && [ -n "$_git_email" ]; then
        MAINTAINER="$_git_name <$_git_email>"
    else
        echo "[!] DEB_MAINTAINER not set and no git identity found; using the default maintainer." >&2
        echo "    Override for a different contact: DEB_MAINTAINER='Your Name <you@example.org>' packaging/build-deb.sh" >&2
        MAINTAINER="Matin Ghorbani <Mating5686@gmail.com>"
    fi
fi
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
# Escape the maintainer string for sed's replacement side: a literal backslash,
# the "&" (which means "the whole match") or the "|" delimiter in a name/email would
# otherwise corrupt the generated control file.
MAINTAINER_ESC=$(printf '%s' "$MAINTAINER" | sed -e 's/[\\&|]/\\&/g')
sed -e "s|@VERSION@|$VERSION|" -e "s|@SIZE@|$SIZE|" -e "s|@MAINTAINER@|$MAINTAINER_ESC|" \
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
