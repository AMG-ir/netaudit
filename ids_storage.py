"""SQLite persistence for IDS alerts and reviewed rules."""

from __future__ import annotations

import json
import sqlite3
import time


MAX_ALERTS = 5000

# Rule fields are operator-supplied through the dashboard and then read back into
# the live engine, so they must be validated/bounded here (single source), not
# trusted as an arbitrary dict.
RULE_ACTIONS = {"alert", "block", "monitor"}
MAX_RULE_THRESHOLD = 100000

# bool("false") is True in Python, so a form/JSON that sends enabled as the *string*
# "false" would otherwise be stored as an enabled rule. Mirror ids_engine._as_bool.
_FALSE_STRINGS = {"", "false", "0", "no", "off", "none", "null"}


def _as_bool(value, default=True):
    """Coerce a possibly-string flag to a real boolean; missing -> default."""
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in _FALSE_STRINGS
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
        (alert["id"], alert.get("created", time.time()), alert.get("severity"),
         alert.get("rule_id"), alert.get("source"), alert.get("title"),
         json.dumps(alert.get("evidence", {}), ensure_ascii=False), alert.get("action"),
         alert.get("confidence"), alert.get("risk_score"), alert.get("status")))
    db.commit()
    prune_alerts(db, keep)


def list_alerts(db, limit=100):
    rows = db.execute(
        "SELECT id,created,severity,rule_id,source,title,evidence_json,action,confidence,risk_score,status "
        "FROM ids_alerts ORDER BY created DESC LIMIT ?", (max(1, min(int(limit), 1000)),)).fetchall()
    return [{"id": row[0], "created": row[1], "severity": row[2], "rule_id": row[3],
             "source": row[4], "title": row[5], "evidence": json.loads(row[6]), "action": row[7],
             "confidence": row[8], "risk_score": row[9], "status": row[10]} for row in rows]


def upsert_rule(db, rule):
    rule = normalize_rule(rule)
    db.execute("INSERT OR REPLACE INTO ids_rules VALUES (?, ?, ?, ?, ?, ?)",
               (rule["rule_id"], int(rule["enabled"]), rule["action"],
                rule["threshold"], json.dumps(rule["allowlist"]), time.time()))
    db.commit()


def list_rules(db):
    rows = db.execute("SELECT rule_id,enabled,action,threshold,allowlist_json,updated FROM ids_rules ORDER BY rule_id").fetchall()
    return [{"rule_id": row[0], "enabled": bool(row[1]), "action": row[2], "threshold": row[3],
             "allowlist": json.loads(row[4]), "updated": row[5]} for row in rows]

