"""Risk prioritization for the NetAudit Vulnerability Management Center (VMC).

This module turns the raw ``vmc_vulns`` / ``vmc_assets`` rows into a ranked,
actionable risk view.  It deliberately does NOT invent its own arithmetic: every
asset score is produced by :func:`security_audit.compute_risk`, the same weighted,
saturating (noisy-OR) model the rest of NetAudit uses.  Reusing that single model is
why a "CRITICAL" asset here means exactly the same thing as a "CRITICAL" host in a
network audit report - two ad-hoc sums would drift apart and confuse triage.

Design principles that explain the WHY behind the code below:

* Never fabricate a CVSS.  A vulnerability's severity is taken from its explicit
  ``severity`` column first, then derived from ``cvss`` when present, and only when a
  finding is genuinely unquantified (no severity, no CVSS) do we fall back to a
  conservative MEDIUM.  Under-assuming an unquantified weakness would silently drop a
  real asset out of the prioritized queue, which is the worse failure mode for a
  security tool.
* Only *open* workflow states contribute to live risk.  A ``fixed`` finding is no
  longer something an operator must act on, so it is excluded from scoring while still
  remaining in the table for history.
"""

from __future__ import annotations

import numbers

import security_audit


# Workflow states that still represent live, actionable risk.  Anything else
# (notably ``fixed``) is treated as closed and excluded from scoring.
OPEN_STATUSES = ("open", "acknowledged", "reopened")

# Severity buckets we report in by_severity breakdowns.  Order is most->least severe.
SEVERITY_BUCKETS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# Rank used only as a tie-breaker when CVSS is missing or equal: lower == more urgent.
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}


def _row_get(row, key):
    """Read a column from a mapping, a sqlite3.Row, or a plain object.

    The public helpers accept whatever shape the caller has - a dict built here, a
    ``sqlite3.Row`` from a cursor, or a simple record object - so a single accessor
    keeps that flexibility without leaking the lookup mechanics everywhere.
    """
    if isinstance(row, dict):
        return row.get(key)
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return getattr(row, key, None)


def severity_from_cvss(cvss):
    """Map a CVSS v3 base score onto its severity band, or ``None``.

    Returns ``None`` when ``cvss`` is absent or not a real number so callers can tell
    "unknown" apart from a genuine 0.0 ("NONE").  Booleans are rejected on purpose:
    ``isinstance(True, int)`` is true in Python, but a CVSS score is never a flag.
    Negative or otherwise out-of-range values collapse to ``NONE`` (no risk).
    """
    if isinstance(cvss, bool) or not isinstance(cvss, (int, float, numbers.Real)):
        return None
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0.0:
        return "LOW"
    return "NONE"


def effective_severity(row):
    """Best-supported severity for one vulnerability row.

    Order of trust: an explicit ``severity`` wins, then a band derived from ``cvss``,
    and finally a conservative ``MEDIUM``.  The MEDIUM fallback is only reached for a
    genuinely unquantified finding (no severity and no usable CVSS); assuming LOW there
    would under-rank real weaknesses, so we err toward keeping the asset visible in the
    queue.  A CVSS of exactly 0.0 is *quantified* (it means "no risk"), so it correctly
    yields ``NONE`` rather than the MEDIUM default.
    """
    sev = _row_get(row, "severity")
    if sev is not None and str(sev).strip():
        return str(sev).strip().upper()
    band = severity_from_cvss(_row_get(row, "cvss"))
    if band:
        return band
    return "MEDIUM"


def _fetch_open_vulns(conn, asset_id):
    """Return the open vulnerability rows for one asset as dicts, parameterized.

    Status is matched case-insensitively against the OPEN_STATUSES set; unknown, empty
    or NULL states are *not* counted as open, matching the contract that only
    open/acknowledged/reopened carry live risk.
    """
    placeholders = ",".join("?" for _ in OPEN_STATUSES)
    sql = (
        "SELECT asset_id, cve, product, version, cvss, severity, confidence, status "
        "FROM vmc_vulns "
        "WHERE asset_id = ? AND LOWER(TRIM(COALESCE(status, ''))) IN (%s)" % placeholders
    )
    cur = conn.execute(sql, (asset_id, *OPEN_STATUSES))
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _sort_key_for_top_cves(row):
    """Sort key that orders vulnerabilities by CVSS desc, then severity, then CVE.

    A missing / non-numeric CVSS is treated as -1 so quantified findings surface first;
    ties (including the many CVSS-less rows) break on severity, then the CVE string for
    a stable, deterministic order.
    """
    cvss = _row_get(row, "cvss")
    cvss_val = cvss if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else -1.0
    sev_rank = _SEVERITY_RANK.get(effective_severity(row), 9)
    cve = _row_get(row, "cve") or ""
    return (-cvss_val, sev_rank, cve)


def score_asset(conn, asset_id):
    """Score one asset's open vulnerabilities through the shared risk model.

    Each open vuln is mapped to a ``compute_risk`` finding (severity from
    :func:`effective_severity`, category ``vulnerability`` so it gets the neutral 1.0
    category weight, confidence defaulting to MEDIUM) and fed to
    :func:`security_audit.compute_risk`.  An asset with no open vulns scores 0 / NONE.
    """
    rows = _fetch_open_vulns(conn, asset_id)
    findings = [{
        "severity": effective_severity(row),
        "category": "vulnerability",
        "confidence": (_row_get(row, "confidence") or "MEDIUM"),
    } for row in rows]

    risk = security_audit.compute_risk(findings)

    by_severity = {bucket: 0 for bucket in SEVERITY_BUCKETS}
    for row in rows:
        sev = effective_severity(row)
        if sev in by_severity:
            by_severity[sev] += 1

    ordered = sorted(rows, key=_sort_key_for_top_cves)
    top_cves = [row["cve"] for row in ordered
                if row.get("cve") and str(row["cve"]).strip()][:5]

    return {
        "asset_id": asset_id,
        "score": risk["score"],
        "level": risk["level"],
        "open_vulns": len(rows),
        "by_severity": by_severity,
        "top_cves": top_cves,
    }


def _asset_inventory(conn):
    """Return ``{asset_id: (ip, hostname)}`` for every known asset."""
    cur = conn.execute("SELECT asset_id, ip, hostname FROM vmc_assets")
    return {r[0]: (r[1], r[2]) for r in cur.fetchall()}


def _all_open_asset_ids(conn):
    """Asset ids that currently have at least one open vuln (parameterized IN list)."""
    placeholders = ",".join("?" for _ in OPEN_STATUSES)
    sql = ("SELECT DISTINCT asset_id FROM vmc_vulns "
           "WHERE LOWER(TRIM(COALESCE(status, ''))) IN (%s)" % placeholders)
    cur = conn.execute(sql, OPEN_STATUSES)
    return [r[0] for r in cur.fetchall()]


def prioritize(conn, top=20):
    """Rank assets by live risk, highest score first.

    The candidate set is the union of the inventory and any asset that still has an
    open vuln, so a finding never disappears from the queue merely because its asset
    row is missing (ip/hostname then fall back to ``None``).  Ordering is score desc,
    then open-vuln count desc, then asset id for determinism; assets with zero open
    vulns naturally sort last.  ``top`` caps the list length; pass ``None`` for all.
    """
    inventory = _asset_inventory(conn)
    candidates = set(inventory) | set(_all_open_asset_ids(conn))

    items = []
    for asset_id in candidates:
        scored = score_asset(conn, asset_id)
        ip, hostname = inventory.get(asset_id, (None, None))
        items.append({
            "asset_id": asset_id,
            "ip": ip,
            "hostname": hostname,
            "score": scored["score"],
            "level": scored["level"],
            "open_vulns": scored["open_vulns"],
        })

    items.sort(key=lambda x: (-x["score"], -x["open_vulns"], str(x["asset_id"])))
    if top is not None and top >= 0:
        items = items[:top]
    return items


def portfolio_summary(conn):
    """Aggregate the whole portfolio into counts and the top-risk shortlist.

    ``by_severity`` and ``critical_assets`` are derived from :func:`effective_severity`
    of each open vuln, so a CRITICAL asset is one carrying at least one open finding the
    model treats as CRITICAL (explicit severity or CVSS >= 9.0).  ``top_risk`` reuses
    :func:`prioritize` so the summary and the ranked queue can never disagree.
    """
    cur = conn.execute("SELECT COUNT(*) FROM vmc_assets")
    asset_count = cur.fetchone()[0]

    placeholders = ",".join("?" for _ in OPEN_STATUSES)
    sql = ("SELECT asset_id, cve, product, version, cvss, severity, confidence, status "
           "FROM vmc_vulns "
           "WHERE LOWER(TRIM(COALESCE(status, ''))) IN (%s)" % placeholders)
    cur = conn.execute(sql, OPEN_STATUSES)
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]

    by_severity = {bucket: 0 for bucket in SEVERITY_BUCKETS}
    critical_asset_ids = set()
    for row in rows:
        sev = effective_severity(row)
        if sev in by_severity:
            by_severity[sev] += 1
        if sev == "CRITICAL":
            critical_asset_ids.add(row["asset_id"])

    return {
        "assets": asset_count,
        "open_vulns": len(rows),
        "by_severity": by_severity,
        "critical_assets": len(critical_asset_ids),
        "top_risk": prioritize(conn, top=5),
    }
