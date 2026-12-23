"""Asset inventory for the Vulnerability Management Center (VMC).

This module owns the ``vmc_assets`` table, which is the join key every other VMC
module (history, remediation, risk) hangs findings off of. Because that key has to
survive repeated scans of the same machine, ``asset_id_for`` is deliberately
deterministic: the same host always maps to the same id regardless of scan order or
timing, otherwise history would fragment into phantom assets.

Only stdlib (sqlite3/json/time) is used and all SQL is parameterised so a crafted
hostname/ip can never inject statements. Nothing is invented: fields absent from the
scan report stay NULL rather than being guessed.
"""

from __future__ import annotations

import json
import sqlite3
import time


def ensure_schema(conn):
    """Create the ``vmc_assets`` table if missing.

    Kept idempotent (CREATE TABLE IF NOT EXISTS, no foreign keys) so this module can
    be initialised independently of its siblings and re-run safely on an existing DB.
    """
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vmc_assets (
            asset_id      TEXT PRIMARY KEY,
            ip            TEXT,
            mac           TEXT,
            vendor        TEXT,
            os            TEXT,
            hostname      TEXT,
            services_json TEXT,
            first_seen    REAL,
            last_seen     REAL,
            source        TEXT
        )
        """
    )
    conn.commit()


def _clean(value):
    """Return a stripped string or None. Empty/whitespace/missing values collapse to
    None so we never key or store an asset on a blank field."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def asset_id_for(host):
    """Derive a stable asset id from a host entry.

    Precedence is ip > mac > hostname: an IP is the most reliable join key for a
    scanned host, a MAC covers the DHCP-renewal case where the IP moved, and a
    hostname is a last resort. Returns None when the host has none of them, so the
    caller can skip unusable entries rather than creating an unkeyable asset.
    """
    if not isinstance(host, dict):
        return None
    return _clean(host.get("ip")) or _clean(host.get("mac")) or _clean(host.get("hostname"))


def _services_list(host):
    """Build the canonical services list for a host from its port->info dict.

    The scan report keys services by port string with product/version/service
    metadata; we flatten to a list of dicts so JSON storage is order-stable and easy
    for the UI to render. Missing metadata becomes None instead of a fabricated value.
    """
    services = host.get("services")
    result = []
    if isinstance(services, dict):
        for port, info in services.items():
            info = info if isinstance(info, dict) else {}
            result.append(
                {
                    "port": _clean(port),
                    "product": _clean(info.get("product")),
                    "version": _clean(info.get("version")),
                    "service": _clean(info.get("service")),
                }
            )
    return result


def _os_name(host):
    """Extract the guessed OS string from an optional os_guess block, or None."""
    guess = host.get("os_guess")
    if isinstance(guess, dict):
        return _clean(guess.get("os"))
    return None


def record_assets(conn, report, source="scan", now=None):
    """Upsert every host in a scan report into ``vmc_assets``.

    ``now`` defaults to wall-clock time but is injectable so callers (and tests) can
    pin timestamps. On first sighting we set first_seen=last_seen=now; on a repeat
    scan we preserve first_seen and only advance last_seen, which is what makes the
    asset's lifetime observable. Returns the number of hosts written.
    """
    if now is None:
        now = time.time()
    hosts = report.get("hosts") if isinstance(report, dict) else None
    if not isinstance(hosts, list):
        return 0

    written = 0
    cur = conn.cursor()
    for host in hosts:
        if not isinstance(host, dict):
            continue
        aid = asset_id_for(host)
        if aid is None:
            continue
        services_json = json.dumps(_services_list(host), ensure_ascii=False)
        ip = _clean(host.get("ip"))
        mac = _clean(host.get("mac"))
        vendor = _clean(host.get("vendor"))
        os_name = _os_name(host)
        hostname = _clean(host.get("hostname"))

        row = cur.execute(
            "SELECT first_seen FROM vmc_assets WHERE asset_id = ?", (aid,)
        ).fetchone()
        if row is None:
            cur.execute(
                """
                INSERT INTO vmc_assets
                    (asset_id, ip, mac, vendor, os, hostname,
                     services_json, first_seen, last_seen, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, ip, mac, vendor, os_name, hostname,
                 services_json, now, now, source),
            )
        else:
            first_seen = row[0] if row[0] is not None else now
            cur.execute(
                """
                UPDATE vmc_assets
                   SET ip = ?, mac = ?, vendor = ?, os = ?, hostname = ?,
                       services_json = ?, last_seen = ?, source = ?
                 WHERE asset_id = ?
                """,
                (ip, mac, vendor, os_name, hostname,
                 services_json, now, source, aid),
            )
            # first_seen intentionally left untouched to preserve asset lifetime.
            _ = first_seen
        written += 1

    conn.commit()
    return written


def record_agent_snapshot(conn, snapshot, source="agent", now=None):
    """Best-effort enrichment of an existing asset from an agent endpoint snapshot.

    Agents see the local machine (listeners, services, hostname) but may not share a
    clean key with the scanner's view, so we only enrich when we can match an existing
    asset by IP. Anything unexpected is swallowed: an agent must never corrupt or
    crash the inventory, and a snapshot we cannot reliably key is simply skipped.
    """
    if now is None:
        now = time.time()
    if not isinstance(snapshot, dict):
        return 0

    ip = _clean(snapshot.get("ip")) or _clean(snapshot.get("address"))
    if ip is None:
        return 0

    row = conn.execute(
        "SELECT services_json FROM vmc_assets WHERE asset_id = ?", (ip,)
    ).fetchone()
    if row is None:
        # No scanner-side asset to enrich; do not fabricate one from partial data.
        return 0

    hostname = _clean(snapshot.get("hostname")) or _clean(snapshot.get("platform"))

    # Merge agent-observed listeners into the existing service list without dropping
    # what the scanner already recorded; corrupt stored JSON degrades to a fresh list.
    try:
        services = json.loads(row[0]) if row[0] else []
        if not isinstance(services, list):
            services = []
    except (ValueError, TypeError):
        services = []

    seen = {(s.get("port"), s.get("product")) for s in services if isinstance(s, dict)}
    listeners = snapshot.get("listeners")
    if isinstance(listeners, list):
        for listener in listeners:
            if not isinstance(listener, dict):
                continue
            port = _clean(listener.get("port"))
            if (port, None) in seen:
                continue
            services.append(
                {"port": port, "product": None, "version": None, "service": None}
            )
            seen.add((port, None))

    cur = conn.cursor()
    if hostname:
        cur.execute(
            "UPDATE vmc_assets SET hostname = ? WHERE asset_id = ?", (hostname, ip)
        )
    cur.execute(
        "UPDATE vmc_assets SET services_json = ?, last_seen = ?, source = ? "
        "WHERE asset_id = ?",
        (json.dumps(services, ensure_ascii=False), now, source, ip),
    )
    conn.commit()
    return 1


def _row_to_asset(row):
    """Convert a vmc_assets row tuple into an asset dict. services_json is parsed
    defensively: malformed stored JSON yields an empty list rather than raising, so a
    single bad row cannot break inventory listing for the whole fleet."""
    (asset_id, ip, mac, vendor, os_name, hostname,
     services_json, first_seen, last_seen, source) = row
    try:
        services = json.loads(services_json) if services_json else []
        if not isinstance(services, list):
            services = []
    except (ValueError, TypeError):
        services = []
    return {
        "asset_id": asset_id,
        "ip": ip,
        "mac": mac,
        "vendor": vendor,
        "os": os_name,
        "hostname": hostname,
        "services": services,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "source": source,
    }


_ASSET_COLUMNS = (
    "asset_id, ip, mac, vendor, os, hostname, services_json, "
    "first_seen, last_seen, source"
)


def list_assets(conn):
    """Return every asset as a dict (services parsed). Ordered by last_seen desc so
    the freshest hosts surface first in the UI."""
    rows = conn.execute(
        "SELECT %s FROM vmc_assets ORDER BY last_seen DESC" % _ASSET_COLUMNS
    ).fetchall()
    return [_row_to_asset(row) for row in rows]


def get_asset(conn, asset_id):
    """Return a single asset dict by id, or None if it does not exist."""
    row = conn.execute(
        "SELECT %s FROM vmc_assets WHERE asset_id = ?" % _ASSET_COLUMNS,
        (asset_id,),
    ).fetchone()
    return _row_to_asset(row) if row else None


def asset_count(conn):
    """Number of assets currently tracked."""
    row = conn.execute("SELECT COUNT(*) FROM vmc_assets").fetchone()
    return int(row[0]) if row else 0


def asset_services(conn, asset_id):
    """Return the parsed service list for one asset, or [] when unknown/corrupt."""
    asset = get_asset(conn, asset_id)
    if not asset:
        return []
    return asset["services"]
