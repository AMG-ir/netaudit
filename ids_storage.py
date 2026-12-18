"""SQLite persistence for IDS alerts and reviewed rules."""

from __future__ import annotations

import json
import sqlite3
import time


MAX_ALERTS = 5000


def open_store(path, check_same_thread=True):
    db = sqlite3.connect(path, timeout=5, check_same_thread=check_same_thread)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS ids_alerts (id TEXT PRIMARY KEY, created REAL, severity TEXT, rule_id TEXT, source TEXT, title TEXT, evidence_json TEXT, action TEXT)")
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
    db.execute("INSERT OR REPLACE INTO ids_alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               (alert["id"], alert.get("created", time.time()), alert.get("severity"),
                alert.get("rule_id"), alert.get("source"), alert.get("title"),
                json.dumps(alert.get("evidence", {}), ensure_ascii=False), alert.get("action")))
    db.commit()
    prune_alerts(db, keep)


def list_alerts(db, limit=100):
    rows = db.execute("SELECT id,created,severity,rule_id,source,title,evidence_json,action FROM ids_alerts ORDER BY created DESC LIMIT ?", (max(1, min(int(limit), 1000)),)).fetchall()
    return [{"id": row[0], "created": row[1], "severity": row[2], "rule_id": row[3],
             "source": row[4], "title": row[5], "evidence": json.loads(row[6]), "action": row[7]} for row in rows]


def upsert_rule(db, rule):
    db.execute("INSERT OR REPLACE INTO ids_rules VALUES (?, ?, ?, ?, ?, ?)",
               (rule["rule_id"], int(bool(rule.get("enabled", True))), rule.get("action", "alert"),
                int(rule.get("threshold", 20)), json.dumps(rule.get("allowlist", [])), time.time()))
    db.commit()


def list_rules(db):
    rows = db.execute("SELECT rule_id,enabled,action,threshold,allowlist_json,updated FROM ids_rules ORDER BY rule_id").fetchall()
    return [{"rule_id": row[0], "enabled": bool(row[1]), "action": row[2], "threshold": row[3],
             "allowlist": json.loads(row[4]), "updated": row[5]} for row in rows]

