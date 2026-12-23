"""Provenance-aware local OSV/NVD advisory cache.

Updates are explicit and opt-in. The cache records source, timestamp and
request scope; callers can inspect or replace it without the scanner silently
downloading data during an audit.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path


USER_AGENT = "NetAudit-CVE-Database/1.0"
# Single source of truth for which OSV ecosystems we accept. update_osv() gates on this,
# and the dashboard derives its allowlist from it too, so the two can never diverge (the
# dashboard previously advertised ecosystems that update_osv would reject with a 400).
OSV_ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "RubyGems", "Maven", "Hex",
                  "Packagist", "NuGet", "Pub", "CPAN", "Linux", "OSS-Fuzz")


def _version_key(value):
    """Numeric tuple of a version string for ordering; empty string sorts first.

    Only the leading numeric-dotted core is used, so a pre-release/build tag such as
    '1.0.0-rc1' or '1.0.0+build5' does NOT contribute its trailing digits (which would
    otherwise make a pre-release compare as greater than the release it precedes)."""
    core = re.search(r"\d+(?:\.\d+)*", str(value or ""))
    match = re.findall(r"\d+", core.group(0)) if core else []
    return tuple(int(item) for item in match[:8])


def load_database(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {"schema": 1, "advisories": []}
    except (OSError, ValueError):
        return {"schema": 1, "advisories": []}


def save_database(path, database):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(database, indent=2, ensure_ascii=False), encoding="utf-8")
    temp.replace(target)


def fetch_json(url, timeout=15):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def osv_to_advisory(vuln, package=None, ecosystem=None):
    """Normalize ONE OSV vulnerability record into a version-matchable advisory.

    OSV describes affected packages with range events like {"introduced": "0"} /
    {"fixed": "1.2.3"} plus an explicit affected-versions list. The previous cache
    discarded all of that and kept only id/package/ecosystem, so advisory matching
    could never see a version and OSV data was a dead end. We retain the boundaries
    here so `as_matchable_advisories` can turn them into real matches."""
    if not isinstance(vuln, dict):
        return None
    vuln_id = vuln.get("id")
    if not vuln_id:
        return None
    affected = [item for item in (vuln.get("affected") or []) if isinstance(item, dict)]
    first = affected[0] if affected else {}
    pkg = first.get("package") if isinstance(first.get("package"), dict) else {}
    name = str(pkg.get("name") or package or "").strip()
    eco = str(pkg.get("ecosystem") or ecosystem or "").strip()
    cves = sorted({str(alias) for alias in (vuln.get("aliases") or [])
                   if str(alias).upper().startswith("CVE-")})
    fixed_versions = set()
    last_affected_versions = set()
    introduced = None
    intervals = []
    for item in affected:
        for rng in item.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            # A range's events are an ordered sequence like
            # [{"introduced":"0"},{"fixed":"1.2.3"},{"introduced":"2.0"},{"fixed":"2.1"}]:
            # each introduced..fixed (or introduced..last_affected) pair is ONE affected
            # interval. Treating every fixed as "all versions below are vulnerable" (the
            # old behavior) would wrongly flag versions BELOW `introduced`.
            pending_introduced = None
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    pending_introduced = str(event["introduced"]) if event.get("introduced") else None
                    if introduced is None and event.get("introduced"):
                        introduced = str(event["introduced"])
                elif "fixed" in event and event["fixed"]:
                    fixed_versions.add(str(event["fixed"]))
                    intervals.append({"introduced": pending_introduced,
                                      "fixed": str(event["fixed"]), "last_affected": None})
                    pending_introduced = None
                elif "last_affected" in event and event["last_affected"]:
                    last_affected_versions.add(str(event["last_affected"]))
                    intervals.append({"introduced": pending_introduced,
                                      "fixed": None, "last_affected": str(event["last_affected"])})
                    pending_introduced = None
    versions = []
    for item in affected:
        raw_versions = item.get("versions")
        if not isinstance(raw_versions, (list, tuple)):
            continue  # malformed OSV record (e.g. versions is a dict) must not crash us
        for version in list(raw_versions)[:500]:
            versions.append(str(version))
    lowest_fixed = min(fixed_versions, key=_version_key) if fixed_versions else None
    return {"id": vuln_id, "summary": vuln.get("summary", ""), "modified": vuln.get("modified"),
            "source": "OSV", "package": name, "ecosystem": eco, "cves": cves,
            "introduced": introduced, "fixed": lowest_fixed,
            "intervals": intervals,
            "fixed_versions": sorted(fixed_versions, key=_version_key),
            "last_affected_versions": sorted(last_affected_versions, key=_version_key),
            "versions": sorted(set(versions))[:500]}


def as_matchable_advisories(database, product=None):
    """Convert a stored OSV cache into advisory records the matcher (advanced_audit.
    match_cve_advisories) consumes.

    Prefers the precise affected INTERVALS (introduced..fixed / introduced..last_affected)
    so a version below `introduced` is NOT flagged. Falls back to flat fixed versions for
    older caches that lack intervals. Returns [] for an empty/unknown cache."""
    advisories = database.get("advisories") if isinstance(database, dict) else database
    out = []
    seen = set()
    for advisory in advisories or []:
        if not isinstance(advisory, dict):
            continue
        prod = str(advisory.get("package") or "").strip().lower()
        if not prod or (product and prod != str(product).lower()):
            continue
        cve_ids = advisory.get("cves") or [advisory.get("id")]
        intervals = advisory.get("intervals")
        if intervals:
            bounds = [(iv.get("introduced"), iv.get("fixed"), iv.get("last_affected"))
                      for iv in intervals if isinstance(iv, dict) and (iv.get("fixed") or iv.get("last_affected"))]
        else:
            fixed_list = advisory.get("fixed_versions") or (
                [advisory["fixed"]] if advisory.get("fixed") else [])
            bounds = [(advisory.get("introduced"), below, None) for below in fixed_list]
        for intro, below, last in bounds:
            if not below and not last:
                continue
            for cve in cve_ids:
                key = (prod, intro, below, last, cve)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"product": prod, "introduced": intro, "below": below,
                            "last_affected": last, "cve": cve,
                            "source": "OSV", "ecosystem": advisory.get("ecosystem")})
    return out


def update_osv(path, package, ecosystem="PyPI", timeout=15):
    if not package or len(package) > 200 or ecosystem not in OSV_ECOSYSTEMS:
        raise ValueError("unsupported package or ecosystem")
    return update_osv_query(path, package, ecosystem, timeout)


def update_osv_query(path, package, ecosystem="PyPI", timeout=15):
    body = json.dumps({"package": {"name": package, "ecosystem": ecosystem}}).encode("utf-8")
    request = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, dict):
        payload = {}  # a proxied/defaced non-object body must not crash .get below
    database = load_database(path)
    advisories = database.setdefault("advisories", [])
    for item in payload.get("vulns", []) or []:
        record = osv_to_advisory(item, package=package, ecosystem=ecosystem)
        if record:
            advisories.append(record)
    database["advisories"] = list({item.get("id"): item for item in advisories if item.get("id")}.values())
    database["updated_at"] = time.time()
    database["source"] = "https://osv.dev"
    database["schema"] = 2
    save_database(path, database)
    return database

