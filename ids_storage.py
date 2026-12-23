"""SQLite persistence for IDS alerts and reviewed rules."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid


MAX_ALERTS = 5000

# Rule fields are operator-supplied through the dashboard and then read back into
# the live engine, so they must be validated/bounded here (single source), not
# trusted as an arbitrary dict.
RULE_ACTIONS = {"alert", "block", "monitor"}
MAX_RULE_THRESHOLD = 100000

# The `status` column is operator-facing (triage state). set_alert_status only accepts
# these, so a hand-crafted request cannot stuff arbitrary text into the alert log.
ALERT_STATUSES = {"Needs Review", "Acknowledged", "Dismissed"}

# Only recognised tokens are accepted. bool("false") is True in Python, and a lenient
# cast also let any junk string become an enabled rule; unknown strings now raise.
_TRUE_STRINGS = {"true", "1", "yes", "on", "y", "t"}
_FALSE_STRINGS = {"", "false", "0", "no", "off", "none", "null", "n", "f"}


def _as_bool(value, default=True):
    """Strictly coerce a boolean flag. None -> default; a string must be a recognised
    true/false token, anything else raises ValueError."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUE_STRINGS:
            return True
        if low in _FALSE_STRINGS:
            return False
        raise ValueError(f"enabled must be a boolean, got {value!r}")
    return bool(value)


def normalize_rule(rule):
    """Return a safe rule dict or raise ValueError on bad input.

    action is allowlisted, threshold is a bounded integer, allowlist is a list of
    short strings, enabled is a bool. This is the shape stored and later applied."""
    rule_id = str(rule.get("rule_id", "")).strip()
    if not rule_id:
        raise ValueError("rule_id is required")
    action = str(rule.get("action", "alert")).strip().lower()
    if action not in RULE_ACTIONS:
        raise ValueError("action must be one of: " + ", ".join(sorted(RULE_ACTIONS)))
    try:
        threshold = int(rule.get("threshold", 20))
    except (TypeError, ValueError):
        raise ValueError("threshold must be an integer")
    if not 1 <= threshold <= MAX_RULE_THRESHOLD:
        raise ValueError(f"threshold must be between 1 and {MAX_RULE_THRESHOLD}")
    raw_allow = rule.get("allowlist", []) or []
    if not isinstance(raw_allow, (list, tuple)):
        raise ValueError("allowlist must be a list")
    allowlist = [str(item).strip()[:64] for item in raw_allow][:1000]
    return {"rule_id": rule_id[:128], "enabled": _as_bool(rule.get("enabled", True)),
            "action": action, "threshold": threshold, "allowlist": allowlist}


_ALERT_COLUMNS = ("id", "created", "severity", "rule_id", "source", "title",
                  "evidence_json", "action", "confidence", "risk_score", "status")


def _ensure_alert_columns(db):
    """Add the confidence/risk_score/status columns to an ids_alerts table created by an
    older version, so upgrading an existing DB keeps its rows instead of losing them."""
    existing = {row[1] for row in db.execute("PRAGMA table_info(ids_alerts)").fetchall()}
    for column in ("confidence", "risk_score", "status"):
        if column not in existing:
            db.execute(f"ALTER TABLE ids_alerts ADD COLUMN {column}")


def open_store(path, check_same_thread=True):
    db = sqlite3.connect(path, timeout=5, check_same_thread=check_same_thread)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS ids_alerts (id TEXT PRIMARY KEY, created REAL, severity TEXT, rule_id TEXT, source TEXT, title TEXT, evidence_json TEXT, action TEXT, confidence TEXT, risk_score REAL, status TEXT)")
    _ensure_alert_columns(db)
    db.execute("CREATE TABLE IF NOT EXISTS ids_rules (rule_id TEXT PRIMARY KEY, enabled INTEGER, action TEXT, threshold INTEGER, allowlist_json TEXT, updated REAL)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_ids_alerts_created ON ids_alerts(created)")
    # Support query_alerts / severity_summary / count_alerts without full scans.
    db.execute("CREATE INDEX IF NOT EXISTS idx_ids_alerts_severity ON ids_alerts(severity)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_ids_alerts_rule ON ids_alerts(rule_id)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_ids_alerts_status ON ids_alerts(status)")
    db.commit()
    return db


def prune_alerts(db, keep=MAX_ALERTS):
    """Delete the oldest alerts beyond `keep` so a long-running agent cannot grow
    the ids_alerts table without limit. Keeps the newest `keep` rows: the boundary
    is the keep-th newest (OFFSET keep-1), and older rows are removed."""
    db.execute(
        "DELETE FROM ids_alerts WHERE created < "
        "(SELECT created FROM ids_alerts ORDER BY created DESC LIMIT 1 OFFSET ?)",
        (max(0, int(keep) - 1),),
    )
    db.commit()


def save_alert(db, alert, keep=MAX_ALERTS):
    db.execute(
        "INSERT OR REPLACE INTO ids_alerts "
        "(id, created, severity, rule_id, source, title, evidence_json, action, confidence, risk_score, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (alert.get("id") or uuid.uuid4().hex, alert.get("created", time.time()), alert.get("severity"),
         alert.get("rule_id"), alert.get("source"), alert.get("title"),
         json.dumps(alert.get("evidence", {}), ensure_ascii=False), alert.get("action"),
         alert.get("confidence"), alert.get("risk_score"), alert.get("status")))
    db.commit()
    prune_alerts(db, keep)


def _row_to_alert(row):
    """Map a full ids_alerts row to a dict. One corrupt evidence_json must not take
    down the whole alert list (a security log has to stay readable), so a bad/missing
    JSON blob degrades to an empty evidence dict instead of raising."""
    raw_evidence = row[6]
    try:
        evidence = json.loads(raw_evidence) if raw_evidence else {}
    except (ValueError, TypeError):
        evidence = {}
    return {"id": row[0], "created": row[1], "severity": row[2], "rule_id": row[3],
            "source": row[4], "title": row[5], "evidence": evidence, "action": row[7],
            "confidence": row[8], "risk_score": row[9], "status": row[10]}


_ALERT_SELECT = ("id,created,severity,rule_id,source,title,evidence_json,action,"
                 "confidence,risk_score,status")


def list_alerts(db, limit=100):
    rows = db.execute(
        f"SELECT {_ALERT_SELECT} FROM ids_alerts ORDER BY created DESC LIMIT ?",
        (max(1, min(int(limit), 1000)),)).fetchall()
    return [_row_to_alert(row) for row in rows]


def query_alerts(db, severity=None, rule_id=None, source=None, status=None,
                 since=None, until=None, limit=100):
    """Filter the alert log in SQL (the store's real power): any combination of
    severity / rule_id / source / status / [since, until) time window, newest first.
    All parameters are optional and validated/bounded, so this is safe to expose."""
    clauses, params = [], []
    if severity:
        clauses.append("severity = ?")
        params.append(str(severity))
    if rule_id:
        clauses.append("rule_id = ?")
        params.append(str(rule_id))
    if source:
        clauses.append("source = ?")
        params.append(str(source))
    if status:
        clauses.append("status = ?")
        params.append(str(status))
    if since is not None:
        clauses.append("created >= ?")
        params.append(float(since))
    if until is not None:
        clauses.append("created < ?")
        params.append(float(until))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.execute(
        f"SELECT {_ALERT_SELECT} FROM ids_alerts{where} ORDER BY created DESC LIMIT ?",
        (params + [max(1, min(int(limit), 1000))]),
    ).fetchall()
    return [_row_to_alert(row) for row in rows]


def count_alerts(db, severity=None, status=None):
    """Total alerts (optionally by severity/status) across the whole table, not just
    the latest page - so summaries stay correct once the log exceeds the page limit."""
    clauses, params = [], []
    if severity:
        clauses.append("severity = ?")
        params.append(str(severity))
    if status:
        clauses.append("status = ?")
        params.append(str(status))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    row = db.execute(f"SELECT COUNT(*) FROM ids_alerts{where}", params).fetchone()
    return int(row[0]) if row else 0


def severity_summary(db):
    """Bucket every stored alert by severity via SQL GROUP BY (counts ALL rows, unlike
    the previous dashboard path that only saw the latest 1000)."""
    rows = db.execute(
        "SELECT severity, COUNT(*) FROM ids_alerts GROUP BY severity").fetchall()
    return {(row[0] or "unknown"): row[1] for row in rows}


def alerts_timeline(db, since, until, bucket_seconds=60):
    """Count alerts into fixed time windows for the dashboard's attack-vs-traffic
    correlation overlay. Returns [{t, count}] ordered oldest->newest, where t is the
    bucket start (epoch seconds). All inputs are cast/validated; empty range -> []."""
    since = float(since)
    until = float(until)
    bucket_seconds = max(5, int(bucket_seconds))
    if until <= since:
        return []
    rows = db.execute(
        "SELECT CAST((created - ?) / ? AS INTEGER) AS b, COUNT(*) "
        "FROM ids_alerts WHERE created >= ? AND created < ? GROUP BY b ORDER BY b",
        (since, bucket_seconds, since, until)).fetchall()
    return [{"t": since + int(row[0]) * bucket_seconds, "count": int(row[1])}
            for row in rows if row[0] is not None]


def set_alert_status(db, alert_id, status):
    """Move an alert through its triage state. Validates the status token and returns
    True if a row changed, False if the id is unknown."""
    if status not in ALERT_STATUSES:
        raise ValueError("status must be one of: " + ", ".join(sorted(ALERT_STATUSES)))
    cur = db.execute("UPDATE ids_alerts SET status = ? WHERE id = ?", (status, str(alert_id)))
    db.commit()
    return cur.rowcount > 0


def upsert_rule(db, rule):
    rule = normalize_rule(rule)
    db.execute("INSERT OR REPLACE INTO ids_rules VALUES (?, ?, ?, ?, ?, ?)",
               (rule["rule_id"], int(rule["enabled"]), rule["action"],
                rule["threshold"], json.dumps(rule["allowlist"]), time.time()))
    db.commit()


def list_rules(db):
    rows = db.execute("SELECT rule_id,enabled,action,threshold,allowlist_json,updated FROM ids_rules ORDER BY rule_id").fetchall()
    result = []
    for row in rows:
        try:
            allowlist = json.loads(row[4])
        except (ValueError, TypeError):
            allowlist = []   # a corrupt allowlist_json must not 500 the whole list/boot
        result.append({"rule_id": row[0], "enabled": bool(row[1]), "action": row[2],
                       "threshold": row[3], "allowlist": allowlist, "updated": row[5]})
    return result

