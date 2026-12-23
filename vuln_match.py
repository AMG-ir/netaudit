"""CVE/CPE matching engine for the Vulnerability Management Center (VMC).

This module bridges the VMC asset inventory (``vmc_assets``) and the shared
advisory matcher (``advanced_audit.match_cve_advisories``). It is intentionally
OFFLINE and honest:

* It never fabricates a CVE, a CVSS score or a CPE mapping. If a source does not
  carry a CVSS value the unified advisory keeps ``cvss`` as ``None``; if a product
  has no confidently-known CPE, ``product_to_cpe`` returns ``None``.
* Curated CPE entries are limited to a small set of extremely well-known network
  daemons whose ``cpe:/a:vendor:product`` identifiers are unambiguous. A missing
  mapping is safe; a wrong one would mislabel a finding and is dangerous.
* The NVD CSV reader is a best-effort importer for operator-supplied exports, not
  a live feed and not a guarantee of completeness.

Version arithmetic is delegated entirely to ``advanced_audit`` / ``cve_database``
so this module never re-implements (and never diverges from) the shared matching
semantics.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time

import advanced_audit
import cve_database


# Curated, confidently-correct CPE identifiers for common network daemons.
# Keyed by the normalized (whole-token) product name. ``aliases`` lists alternate
# spellings a banner might use. Bare "apache" is deliberately NOT an alias for the
# HTTP Server (Apache ships Tomcat, Subversion, etc.), so we only map the specific
# "httpd" / "http server" spellings -- guessing here would misattribute a CVE.
CURATED_DAEMON_CPE = {
    "openssh": {"cpe": "cpe:/a:openbsd:openssh", "aliases": ["openssh", "open ssh"]},
    "nginx": {"cpe": "cpe:/a:nginx:nginx", "aliases": ["nginx"]},
    "httpd": {"cpe": "cpe:/a:apache:http_server",
              "aliases": ["httpd", "http server", "http_server", "apache httpd"]},
    "openssl": {"cpe": "cpe:/a:openssl:openssl", "aliases": ["openssl"]},
    "vsftpd": {"cpe": "cpe:/a:vsftpd:vsftpd", "aliases": ["vsftpd"]},
    "proftpd": {"cpe": "cpe:/a:proftpd:proftpd", "aliases": ["proftpd"]},
    "dropbear": {"cpe": "cpe:/a:dropbear_ssh_project:dropbear_ssh",
                 "aliases": ["dropbear", "dropbearssh", "dropbear ssh"]},
    "lighttpd": {"cpe": "cpe:/a:lighttpd:lighttpd", "aliases": ["lighttpd"]},
}


def _tokenize(value):
    """Split a product/banner string into lowercase alphanumeric tokens.

    Mirrors the whole-token product matching used by
    ``advanced_audit.match_cve_advisories`` so ``product_to_cpe`` normalizes the
    same way the matcher does (e.g. "OpenSSH_8.2" -> ["openssh", "8", "2"])."""
    return [tok for tok in re.split(r"[^a-z0-9]+", str(value or "").lower()) if tok]


def _contains_subsequence(tokens, needle):
    """True when ``needle`` (a token list) appears as a contiguous run in ``tokens``."""
    n = len(needle)
    if n == 0 or n > len(tokens):
        return False
    return any(tokens[i:i + n] == needle for i in range(len(tokens) - n + 1))


def product_to_cpe(product):
    """Map a product/banner name to a curated ``cpe:/a:vendor:product`` string.

    Case, whitespace and version suffixes are tolerated. Returns ``None`` for any
    product we cannot map with confidence -- this never guesses a vendor."""
    tokens = _tokenize(product)
    if not tokens:
        return None
    for key, entry in CURATED_DAEMON_CPE.items():
        names = [key] + list(entry.get("aliases", []))
        for name in names:
            alias_tokens = _tokenize(name)
            if not alias_tokens:
                continue
            if len(alias_tokens) == 1:
                if alias_tokens[0] in tokens:
                    return entry["cpe"]
            elif _contains_subsequence(tokens, alias_tokens):
                return entry["cpe"]
    return None


def _unify_advisory(item):
    """Normalize one advisory mapping into the unified six-field shape.

    ``cvss`` is preserved only when the source actually supplied it; otherwise it
    stays ``None`` (we never invent a score). ``cpe`` is derived from the product
    name via the curated map (or kept from an explicit field)."""
    product = str(item.get("product") or "").strip()
    cpe = item.get("cpe") or product_to_cpe(product)
    cvss = item.get("cvss")
    if cvss is not None:
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            cvss = None  # a non-numeric score is untrusted -> drop, do not coerce to 0
    return {
        "product": product,
        "cpe": cpe,
        "below": item.get("below"),
        "introduced": item.get("introduced"),
        "last_affected": item.get("last_affected"),
        "cve": item.get("cve"),
        "cvss": cvss,
    }


def normalize_advisories(raw):
    """Accept operator lists, an OSV cache dict, or nothing, and emit unified advisories.

    Handles three input shapes:
      (a) a list of dicts already in ``{product, below, cve, ...}`` form -> pass
          through, enrich ``cpe`` and default ``cvss`` to ``None``;
      (b) an OSV-cache dict ``{schema, advisories: [...]}`` -> run through
          ``cve_database.as_matchable_advisories`` (which yields real product/below
          bounds) then enrich;
      (c) ``None``/empty -> ``[]``.
    """
    if not raw:
        return []
    if isinstance(raw, dict):
        if "advisories" not in raw:
            return []
        matchable = cve_database.as_matchable_advisories(raw)
        return [_unify_advisory(item) for item in matchable]
    if isinstance(raw, (list, tuple)):
        return [_unify_advisory(item) for item in raw if isinstance(item, dict)]
    return []


def _pick(row, *names):
    """Return the first non-empty value among case/space-insensitive column names."""
    for name in names:
        if name in row:
            value = str(row[name]).strip()
            if value:
                return value
    return None


def _product_from_cpe(cpe):
    """Extract the product field from a ``cpe:/`` or ``cpe:2.3:`` URI, else None.

    Only used when the CSV supplies a CPE instead of a bare product name. We keep
    the raw CPE too so ``cpe`` is not lost."""
    parts = str(cpe or "").split(":")
    if len(parts) >= 5 and parts[0] == "cpe":
        # cpe:/a:vendor:product:...  -> parts = [cpe, /a, vendor, product, ...]
        # cpe:2.3:a:vendor:product:... -> parts = [cpe, 2.3, a, vendor, product, ...]
        return parts[4] if parts[1] == "2.3" else parts[3]
    return None


def parse_nvd_csv(text_or_rows):
    """Best-effort importer for operator-supplied NVD-style CSV (NOT a live feed).

    Reads a header row, maps common column names case-insensitively, and emits the
    same unified advisory dicts as ``normalize_advisories``. Rows without a CVE id
    or a product are skipped. ``cvss`` is parsed to a float only when a numeric
    score column is present; otherwise it stays ``None``. Version bounds follow the
    conservative rule: ``version_end_excluding`` -> ``below`` (exclusive),
    ``version_end_including`` -> ``last_affected`` (inclusive), a bare ``version``
    -> ``below`` (documented best-effort assumption).
    """
    if isinstance(text_or_rows, str):
        lines = text_or_rows.splitlines()
    elif text_or_rows is None:
        return []
    else:
        lines = list(text_or_rows)
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        return []
    # Map normalized header -> actual header so lookups are case/space tolerant.
    header_map = {re.sub(r"[^a-z0-9]+", "_", (h or "").strip().lower()).strip("_"): h
                  for h in reader.fieldnames}

    def col(row, *keys):
        for key in keys:
            actual = header_map.get(key)
            if actual is not None:
                value = row.get(actual)
                if value and str(value).strip():
                    return str(value).strip()
        return None

    out = []
    for row in reader:
        cve = col(row, "cve", "id", "cve_id")
        if not cve:
            continue  # a row with no CVE id cannot become a finding -> skip
        product = col(row, "product", "product_name")
        cpe_raw = col(row, "cpe", "cpe_name")
        if not product and cpe_raw:
            product = _product_from_cpe(cpe_raw) or ""
        if not product:
            continue  # no product -> matcher has nothing to key on -> skip
        below = col(row, "version_end_excluding")
        last_affected = col(row, "version_end_including")
        if below is None and last_affected is None:
            below = col(row, "version")  # best-effort: a lone version treated as exclusive upper bound
        cvss_raw = col(row, "cvss_v3_score", "cvss_v3_base_score", "base_score",
                       "basescore", "cvss_v3", "cvss")
        cvss = None
        if cvss_raw is not None:
            try:
                cvss = float(cvss_raw)
            except (TypeError, ValueError):
                cvss = None
        out.append({
            "product": product,
            "cpe": cpe_raw or product_to_cpe(product),
            "below": below,
            "introduced": col(row, "version_start_including", "version_start_excluding"),
            "last_affected": last_affected,
            "cve": cve,
            "cvss": cvss,
        })
    return out


def _asset_services(raw, asset_id):
    """Turn an asset's ``services_json`` into the matcher's services list.

    Accepts either a JSON list of service dicts or a JSON object mapping port ->
    service dict (the shape a scanner's per-host ``services`` uses). Every service
    is tagged with ``host=asset_id`` so findings can be attributed back to the asset.
    Malformed JSON or non-mapping entries are skipped rather than crashing a scan."""
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return []
    else:
        data = raw
    services = []
    if isinstance(data, dict):
        items = list(data.items())
    elif isinstance(data, (list, tuple)):
        items = [(None, entry) for entry in data]
    else:
        return []
    for port, svc in items:
        if not isinstance(svc, dict):
            continue
        product = svc.get("product") or svc.get("service")
        version = svc.get("version")
        if not product or not version:
            continue  # unknown version never matches -> keep intent explicit
        services.append({"product": product, "version": version,
                         "service": svc.get("service"), "port": svc.get("port", port),
                         "host": asset_id})
    return services


def match_assets(conn, advisories, source="vmc", now=None, asset_ids=None):
    """Match every asset's detected services against ``advisories``; return findings.

    Reads ``vmc_assets`` (asset_id, services_json), builds the services list per
    asset, delegates the actual version/CVE logic to
    ``advanced_audit.match_cve_advisories`` (never re-implemented here), then enriches
    each match with a curated ``cpe`` and the ``cvss`` carried by the matching
    advisory (``None`` when the advisory has no score -- never fabricated).

    This function is READ-ONLY: it does not write the database. Persistence/history is
    owned by a sibling VMC module. ``now`` is accepted for signature parity with the
    history writer's timestamping; findings themselves carry no time fields.

    ``asset_ids`` optionally restricts matching to a specific set of assets. The VMC
    pipeline passes the assets present in the *current* scan so a stale inventory row
    (a host not re-observed this run) can neither re-confirm a vulnerability nor be
    auto-closed -- we only reason about what this scan actually saw.
    """
    if now is None:
        now = time.time()
    unified = normalize_advisories(advisories)
    # Build a cvss lookup so a match can be attributed the score its advisory carried.
    cvss_by_cve = {}
    for advisory in unified:
        cve = advisory.get("cve")
        if cve and advisory.get("cvss") is not None and cve not in cvss_by_cve:
            cvss_by_cve[cve] = advisory["cvss"]

    matchable = [{k: v for k, v in advisory.items() if k in ("product", "below", "introduced", "last_affected", "cve")}
                 for advisory in unified]

    findings = []
    if asset_ids is not None:
        wanted = [str(a) for a in asset_ids]
        if not wanted:
            return findings
        marks = ",".join("?" * len(wanted))
        cursor = conn.execute(
            "SELECT asset_id, services_json FROM vmc_assets WHERE asset_id IN (%s)" % marks,
            wanted,
        )
    else:
        cursor = conn.execute("SELECT asset_id, services_json FROM vmc_assets")
    for asset_id, services_json in cursor.fetchall():
        services = _asset_services(services_json, asset_id)
        if not services:
            continue
        for result in advanced_audit.match_cve_advisories(services, matchable):
            findings.append({
                "asset_id": asset_id,
                "cve": result.get("cve"),
                "product": result.get("product"),
                "version": result.get("version"),
                "cvss": cvss_by_cve.get(result.get("cve")),
                "cpe": product_to_cpe(result.get("product")),
                "evidence": result.get("evidence"),
                "confidence": result.get("confidence"),
                "source": source,
            })
    return findings


def _severity_from_cvss(cvss):
    """Derive a severity band from a numeric CVSS v3 score, else None.

    Bands follow the CVSS v3 specification. A missing/zero score yields ``None`` --
    we do not upgrade a scoreless advisory into a fake severity."""
    if cvss is None:
        return None
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def findings_to_vuln_rows(findings):
    """Project match findings into the ``vmc_vulns`` row shape the history module writes.

    Emits ``{asset_id, cve, product, version, cpe, cvss, severity, confidence, source}``.
    ``severity`` is derived ONLY from a present ``cvss``; a scoreless finding keeps
    ``severity`` as ``None`` rather than a guessed band."""
    rows = []
    for finding in findings or []:
        cvss = finding.get("cvss")
        if cvss is not None:
            try:
                cvss = float(cvss)
            except (TypeError, ValueError):
                cvss = None
        rows.append({
            "asset_id": finding.get("asset_id"),
            "cve": finding.get("cve"),
            "product": finding.get("product"),
            "version": finding.get("version"),
            "cpe": finding.get("cpe"),
            "cvss": cvss,
            "severity": _severity_from_cvss(cvss),
            "confidence": finding.get("confidence"),
            "source": finding.get("source", "vmc"),
        })
    return rows
