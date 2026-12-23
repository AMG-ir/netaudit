"""Remediation tracking for the Vulnerability Management Center (VMC).

This is the human workflow layer on top of the vulnerability inventory owned by
the sibling history module (``vmc_vulns``). Every operator-driven status change is
recorded as an immutable event (actor + note + timestamp) in ``vmc_remediation`` so
that remediation progress can be *proven* over time, not just asserted. Because of
that contract we never mutate ``vmc_vulns.status`` without writing a matching event
row, and we only ever create our own table here (``vmc_remediation``) — the vuln
table is the history module's responsibility.
"""

from __future__ import annotations

import sqlite3
import time

# Allowlist of valid remediation workflow states. Kept as a tuple so callers can
# display it and we can validate writes against a single source of truth; a
# hand-crafted request cannot stuff arbitrary text into the status column.
REMEDIATION_STATUSES = ("open", "acknowledged", "fixed", "reopened", "accepted_risk")

# States that still count as "needing attention" for SLA/aging purposes: an item is
# overdue only while it is genuinely unresolved (fixed/accepted_risk are terminal).
_AGING_STATUSES = ("open", "acknowledged", "reopened")

# States that are considered "closed" for the open-count rollup: a remediated or
# risk-accepted finding is no longer outstanding work.
_CLOSED_STATUSES = ("fixed", "accepted_risk")

_SECONDS_PER_DAY = 86400


def _rows_to_dicts(cursor):
    """Convert a cursor's remaining rows into plain dicts.

    Callers (dashboard, API) want JSON-serializable mappings rather than sqlite Row
    objects, and doing it here keeps that conversion in one place."""
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def ensure_schema(conn):
    """Create the remediation event table if absent (idempotent).

    Only ``vmc_remediation`` is owned here; ``vmc_vulns`` is created by the history
    module, so we must not assume or recreate it."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vmc_remediation (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT,
            cve TEXT,
            product TEXT,
            from_status TEXT,
            to_status TEXT,
            actor TEXT,
            note TEXT,
            at REAL
        )
        """
    )
    conn.commit()


def set_status(conn, asset_id, cve, product, to_status, actor="operator", note="", now=None):
    """Transition a vulnerability's status and append an audit event.

    Returns True on success. Returns False (and writes nothing) when ``to_status``
    is not a recognised workflow state or when the referenced vuln row does not
    exist — a status change must always be anchored to a real finding so the trail
    stays trustworthy. ``now`` defaults to wall-clock time for testability."""
    if to_status not in REMEDIATION_STATUSES:
        return False
    if now is None:
        now = time.time()
    # Normalize product the same way the history writer stores it (empty string, never
    # None) so a lookup by a None/'' product still matches the persisted UNIQUE key.
    product = product or ""

    row = conn.execute(
        "SELECT status FROM vmc_vulns WHERE asset_id=? AND cve=? AND product=?",
        (asset_id, cve, product),
    ).fetchone()
    if row is None:
        return False

    from_status = row[0]
    conn.execute(
        "UPDATE vmc_vulns SET status=? WHERE asset_id=? AND cve=? AND product=?",
        (to_status, asset_id, cve, product),
    )
    conn.execute(
        """
        INSERT INTO vmc_remediation
            (asset_id, cve, product, from_status, to_status, actor, note, at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (asset_id, cve, product, from_status, to_status, actor, note, now),
    )
    conn.commit()
    return True


def events(conn, asset_id=None, cve=None, limit=200):
    """Return the remediation audit trail, oldest-first.

    Ordered by ``at`` ascending so replaying the events reconstructs the workflow in
    the sequence an operator actually performed it. Optional asset_id/cve narrow the
    trail to a single finding."""
    clauses = []
    params = []
    if asset_id is not None:
        clauses.append("asset_id=?")
        params.append(asset_id)
    if cve is not None:
        clauses.append("cve=?")
        params.append(cve)
    query = "SELECT * FROM vmc_remediation"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY at ASC LIMIT ?"
    params.append(limit)
    cursor = conn.execute(query, params)
    return _rows_to_dicts(cursor)


def stats(conn):
    """Count findings per status straight from the inventory (vmc_vulns).

    The dashboard shows open/ack/fixed totals; deriving them from the authoritative
    vuln table (not the event log) keeps the numbers correct even if events were
    pruned."""
    cursor = conn.execute("SELECT status, COUNT(*) AS n FROM vmc_vulns GROUP BY status")
    return {row["status"]: row["n"] for row in _rows_to_dicts(cursor)}


def sla_overdue(conn, days=30, now=None):
    """Return unresolved findings whose first_seen is older than ``days``.

    This surfaces remediation aging for the states that still need action. ``now``
    defaults to wall-clock time so tests can drive the cutoff deterministically."""
    if now is None:
        now = time.time()
    cutoff = now - days * _SECONDS_PER_DAY
    placeholders = ",".join("?" for _ in _AGING_STATUSES)
    cursor = conn.execute(
        "SELECT * FROM vmc_vulns WHERE status IN (%s) AND first_seen < ? ORDER BY first_seen ASC"
        % placeholders,
        (*_AGING_STATUSES, cutoff),
    )
    return _rows_to_dicts(cursor)


def open_count(conn):
    """Number of findings that are neither fixed nor risk-accepted.

    The headline "still open" figure for the dashboard: anything not in a terminal
    (closed) state counts as outstanding remediation work."""
    placeholders = ",".join("?" for _ in _CLOSED_STATUSES)
    cursor = conn.execute(
        "SELECT COUNT(*) AS n FROM vmc_vulns WHERE status NOT IN (%s)" % placeholders,
        _CLOSED_STATUSES,
    )
    return cursor.fetchone()[0]
