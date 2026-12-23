"""Vulnerability Management Center (VMC) facade.

This module ties the five independent VMC modules together into the workflow the
dashboard and CLI consume:

    vuln_assets        -> Asset Inventory   (which hosts/services do we have?)
    vuln_match         -> CVE/CPE matching  (which advisories apply to them?)
    vuln_history       -> Vulnerability History (when first/last seen, reopened?)
    vuln_remediation   -> Remediation Tracking  (who acknowledged/fixed what?)
    vuln_risk          -> Risk Prioritization   (which asset matters most?)

Design / honesty notes:
- It is a THIN orchestration layer. All real logic lives in the modules above; this
  only opens the shared SQLite connection, runs the pipeline in order, and shapes the
  API response. Keeping it thin means the modules stay independently testable.
- It NEVER fabricates a CVE or CVSS. Matching only reports what the supplied advisories
  actually prove; CVSS is None unless a source provided it (enforced in vuln_match).
- The VMC is detection + tracking, not exploitation, consistent with the rest of NetAudit.
- A dedicated database file keeps VMC state separate from the IDS alert store, so one
  subsystem's retention/pruning cannot corrupt the other.
"""
from __future__ import annotations

import sqlite3
import time

import vuln_assets
import vuln_history
import vuln_match
import vuln_remediation
import vuln_risk

SCHEMA_VERSION = 1


def open_db(path, check_same_thread=True):
    """Open the VMC SQLite file with the same timeout/threading discipline as ids_storage.

    check_same_thread=False is required because the dashboard serves requests from a
    thread pool; callers serialize access with their own lock (VMC_LOCK in web_monitor).
    """
    conn = sqlite3.connect(str(path), timeout=5, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    return conn


def init(conn):
    """Create every VMC table. Idempotent; safe to call on every open."""
    vuln_assets.ensure_schema(conn)
    vuln_history.ensure_schema(conn)
    vuln_remediation.ensure_schema(conn)
    conn.commit()


def load_advisories(cache=None, extra=None):
    """Build the normalized advisory list the matcher consumes.

    Accepts an already-loaded OSV cache dict (from cve_database.load_database) and/or a
    plain operator list. Returns [] when neither is available so callers can still ingest
    assets and history without inventing vulnerabilities.
    """
    advisories = []
    if cache:
        advisories.extend(vuln_match.normalize_advisories(cache))
    if extra:
        advisories.extend(vuln_match.normalize_advisories(extra))
    return advisories


def ingest_scan(conn, report, advisories=None, source="scan", actor="scanner", now=None):
    """Run the full VMC pipeline for one scan report.

    Order matters and is deliberate:
      1. record assets first, so every finding has a stable asset_id to attach to;
      2. match assets to advisories and upsert into history (new/reopened/updated);
      3. reconcile: any previously-open vuln NOT seen in this scan is auto-marked fixed
         (honest "fixed = no longer observed on a fresh scan"), but only when the scan
         actually produced versioned services - an empty/failed scan must not silently
         close everything.
    Returns a compact summary dict.
    """
    now = time.time() if now is None else now
    init(conn)
    assets_written = vuln_assets.record_assets(conn, report or {}, source=source, now=now)

    # Scope matching to the assets THIS scan actually observed. A host that was simply not
    # included in this run keeps its prior status -- we neither re-confirm nor touch it.
    observed_ids = {
        vuln_assets.asset_id_for(host)
        for host in (report or {}).get("hosts", []) or []
    }
    observed_ids.discard(None)

    findings = vuln_match.match_assets(conn, advisories or [], source=source,
                                       now=now, asset_ids=observed_ids)
    rows = vuln_match.findings_to_vuln_rows(findings)
    tally = vuln_history.record_findings(conn, rows, now=now)

    # Reconcile ONLY assets that actually produced a versioned service in this scan. A host
    # observed but with no detected versions (e.g. version detection failed / a ping-only
    # pass) gives us no evidence to judge a vulnerability -- closing it there would be a
    # false "fixed". A genuinely patched asset still closes: it is re-observed WITH a
    # version, and that version no longer matches.
    versioned_ids = {
        vuln_assets.asset_id_for(host)
        for host in (report or {}).get("hosts", []) or []
        if any(isinstance(svc, dict) and svc.get("version")
               for svc in (host.get("services") or {}).values())
    }
    versioned_ids.discard(None)

    seen_keys = {(r["asset_id"], r["cve"], r["product"] or "") for r in rows}
    fixed = 0
    if advisories and versioned_ids:
        fixed = vuln_history.mark_missing_fixed(conn, seen_keys, now=now,
                                                asset_ids=versioned_ids)

    conn.commit()
    return {
        "assets": assets_written,
        "new": tally.get("new", 0),
        "updated": tally.get("updated", 0),
        "reopened": tally.get("reopened", 0),
        "fixed": fixed,
        "actor": actor,
    }


def overview(conn, top=20):
    """Dashboard-facing roll-up: portfolio risk, ranked assets, remediation stats."""
    init(conn)
    summary = vuln_risk.portfolio_summary(conn)
    ranked = vuln_risk.prioritize(conn, top=top)
    assets = vuln_assets.list_assets(conn)
    for item in ranked:
        # attach vendor/os for display without a second query per asset
        match = next((a for a in assets if a["asset_id"] == item["asset_id"]), None)
        if match:
            item["vendor"] = match.get("vendor")
            item["os"] = match.get("os")
    return {
        "summary": summary,
        "assets": ranked,
        "remediation": vuln_remediation.stats(conn),
        "overdue": len(vuln_remediation.sla_overdue(conn)),
    }


def asset_detail(conn, asset_id):
    """Everything the drill-down panel needs for one asset."""
    init(conn)
    asset = vuln_assets.get_asset(conn, asset_id)
    if not asset:
        return None
    return {
        "asset": asset,
        "risk": vuln_risk.score_asset(conn, asset_id),
        "vulns": vuln_history.timeline(conn, asset_id=asset_id),
        "events": vuln_remediation.events(conn, asset_id=asset_id),
    }


def set_remediation(conn, asset_id, cve, product, status, actor="operator", note=""):
    """Operator-driven status change, logged. Returns True/False (invalid status or
    unknown vuln row -> False)."""
    init(conn)
    ok = vuln_remediation.set_status(conn, asset_id, cve, product, status,
                                     actor=actor, note=note, now=time.time())
    conn.commit()
    return ok


def list_statuses():
    """Expose the canonical remediation statuses to the UI/API so the two never drift."""
    return list(vuln_remediation.REMEDIATION_STATUSES)
