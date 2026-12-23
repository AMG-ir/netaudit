"""Vulnerability history: the durable record of what was found and when.

This module is the memory of the Vulnerability Management Center. It answers
"how long has this asset been exposed?" (first_seen/last_seen) and "when did we
last confirm this is still present?" (last_check). It deliberately owns only the
minimal status vocabulary that history itself can infer -- a finding is 'open'
when first observed, 'reopened' when something previously marked fixed comes
back, and 'fixed' when a rescan no longer observes it. Operator-driven status
changes (acknowledged, risk-accepted, etc.) and the vmc_remediation audit trail
belong to the sibling remediation module, so this file never writes to
vmc_remediation and never invents transitions beyond the three above.
"""

from __future__ import annotations

import sqlite3
import time

# Statuses that mean "still a live exposure" for reconciliation purposes. 'fixed' is
# the terminal state we set here (vuln gone), and 'reopened' is set when a fixed vuln
# returns. 'acknowledged' stays here so a rescan can still close/reopen it. 'accepted_risk'
# is DELIBERATELY excluded: the operator explicitly chose to live with that finding, so a
# rescan must not silently flip it to fixed/reopened -- it is only changed by an explicit
# remediation action.
OPEN_STATUSES = ("open", "acknowledged", "reopened")

# Columns we refresh on every re-observation. Kept as a single tuple so the INSERT
# and UPDATE statements cannot drift apart over time.
_COLUMNS = (
    "asset_id", "cve", "product", "version", "cpe", "cvss", "severity",
    "confidence", "source", "status",
    "first_seen", "last_seen", "last_check",
)


def ensure_schema(conn):
    """Create the vmc_vulns table if absent (idempotent).

    Only vmc_vulns is created here: assets and remediation are owned by sibling
    modules and must not be coupled to this module's lifecycle."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vmc_vulns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT,
            cve TEXT,
            product TEXT,
            version TEXT,
            cpe TEXT,
            cvss REAL,
            severity TEXT,
            confidence TEXT,
            source TEXT,
            status TEXT,
            first_seen REAL,
            last_seen REAL,
            last_check REAL,
            UNIQUE(asset_id, cve, product)
        )
        """
    )
    conn.commit()


def _row_to_dict(cursor, row):
    """Convert a sqlite Row/tuple into a plain dict keyed by column name.

    Done explicitly rather than by swapping conn.row_factory so callers who share
    the connection keep whatever row_factory they configured."""
    if row is None:
        return None
    keys = [col[0] for col in cursor.description]
    return dict(zip(keys, row))


def record_findings(conn, findings, now=None):
    """Upsert scan findings and return {"new": n, "updated": m, "reopened": k}.

    Keyed on UNIQUE(asset_id, cve, product). A brand-new key becomes an 'open'
    row stamped first_seen=last_seen=last_check=now. An existing key refreshes
    its mutable fields and last_seen/last_check; if it had been closed as 'fixed'
    we flip it to 'reopened' because the vulnerability genuinely came back.

    The three counters partition the processed findings, so a reopened row counts
    under 'reopened' and not also under 'updated'. Malformed entries (non-dicts or
    missing asset_id/cve) are skipped silently: a single bad record from one tool
    must not abort an entire scan's history write."""
    if now is None:
        now = time.time()
    counts = {"new": 0, "updated": 0, "reopened": 0}
    if not findings:
        return counts

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        asset_id = finding.get("asset_id")
        cve = finding.get("cve")
        if not asset_id or not cve:
            continue
        product = finding.get("product") or ""

        existing = conn.execute(
            "SELECT id, status FROM vmc_vulns WHERE asset_id=? AND cve=? AND product=?",
            (asset_id, cve, product),
        ).fetchone()

        if existing is None:
            conn.execute(
                """
                INSERT INTO vmc_vulns
                    (asset_id, cve, product, version, cpe, cvss, severity, confidence,
                     source, status, first_seen, last_seen, last_check)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    asset_id, cve, product,
                    finding.get("version"), finding.get("cpe"), finding.get("cvss"),
                    finding.get("severity"), finding.get("confidence"),
                    finding.get("source"), now, now, now,
                ),
            )
            counts["new"] += 1
        else:
            row_id, status = existing[0], existing[1]
            reopened = status == "fixed"
            new_status = "reopened" if reopened else status
            conn.execute(
                """
                UPDATE vmc_vulns
                   SET version=?, cpe=?, cvss=?, severity=?, confidence=?,
                       status=?, last_seen=?, last_check=?
                 WHERE id=?
                """,
                (
                    finding.get("version"), finding.get("cpe"), finding.get("cvss"),
                    finding.get("severity"), finding.get("confidence"),
                    new_status, now, now, row_id,
                ),
            )
            if reopened:
                counts["reopened"] += 1
            else:
                counts["updated"] += 1

    conn.commit()
    return counts


def mark_missing_fixed(conn, seen_keys, now=None, asset_ids=None):
    """Close as 'fixed' any still-open row whose key is absent from the latest scan.

    This is the honest auto-remediation path: we did not observe a fix action, we
    simply no longer see the vulnerability, so it is recorded as fixed-by-absence.
    seen_keys is a set of (asset_id, cve, product) tuples that ARE present. Returns
    the number of rows transitioned to 'fixed'.

    ``asset_ids`` scopes the reconciliation to the assets that were actually observed
    in this scan. Without it we would close vulnerabilities on hosts we did not re-look
    at this run, which would be a false 'fixed'. When provided, only rows for those
    assets are eligible to close."""
    if now is None:
        now = time.time()
    placeholders = ",".join("?" * len(OPEN_STATUSES))
    rows = conn.execute(
        "SELECT id, asset_id, cve, product FROM vmc_vulns WHERE status IN (%s)" % placeholders,
        OPEN_STATUSES,
    ).fetchall()

    scope = None if asset_ids is None else {str(a) for a in asset_ids}
    fixed = 0
    for row in rows:
        if scope is not None and str(row[1]) not in scope:
            continue  # this asset was not re-observed; cannot claim fixed
        key = (row[1], row[2], row[3] or "")
        if key in seen_keys:
            continue
        conn.execute(
            "UPDATE vmc_vulns SET status='fixed', last_check=? WHERE id=?",
            (now, row[0]),
        )
        fixed += 1

    if fixed:
        conn.commit()
    return fixed


def timeline(conn, asset_id=None, cve=None, limit=200):
    """Return finding rows ordered by last_check desc, optionally filtered.

    Newest-confirmed-first is the natural history view: operators want to see what
    was most recently observed at the top."""
    clauses = []
    params = []
    if asset_id is not None:
        clauses.append("asset_id=?")
        params.append(asset_id)
    if cve is not None:
        clauses.append("cve=?")
        params.append(cve)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    if limit is not None:
        params.append(int(limit))
        tail = " LIMIT ?"
    else:
        tail = ""
    cursor = conn.execute(
        "SELECT %s FROM vmc_vulns%s ORDER BY last_check DESC%s"
        % (", ".join(_COLUMNS), where, tail),
        params,
    )
    return [_row_to_dict(cursor, row) for row in cursor.fetchall()]


def open_findings(conn, asset_id=None):
    """Return rows whose status is still a live exposure (open/acknowledged/reopened)."""
    placeholders = ",".join("?" * len(OPEN_STATUSES))
    params = list(OPEN_STATUSES)
    where = "status IN (%s)" % placeholders
    if asset_id is not None:
        where += " AND asset_id=?"
        params.append(asset_id)
    cursor = conn.execute(
        "SELECT %s FROM vmc_vulns WHERE %s ORDER BY last_check DESC"
        % (", ".join(_COLUMNS), where),
        params,
    )
    return [_row_to_dict(cursor, row) for row in cursor.fetchall()]


def status_counts(conn):
    """Return a dict mapping each status value to its row count."""
    cursor = conn.execute("SELECT status, COUNT(*) FROM vmc_vulns GROUP BY status")
    return {row[0]: row[1] for row in cursor.fetchall()}


def vuln_exists(conn, asset_id, cve, product):
    """True if a finding row with this exact key is recorded."""
    row = conn.execute(
        "SELECT 1 FROM vmc_vulns WHERE asset_id=? AND cve=? AND product=? LIMIT 1",
        (asset_id, cve, product or ""),
    ).fetchone()
    return row is not None
