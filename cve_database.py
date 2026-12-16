"""Provenance-aware local OSV/NVD advisory cache.

Updates are explicit and opt-in. The cache records source, timestamp and
request scope; callers can inspect or replace it without the scanner silently
downloading data during an audit.
"""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path


USER_AGENT = "NetAudit-CVE-Database/1.0"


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


def update_osv(path, package, ecosystem="PyPI", timeout=15):
    if not package or len(package) > 200 or ecosystem not in ("PyPI", "npm", "Go", "crates.io", "Maven"):
        raise ValueError("unsupported package or ecosystem")
    return update_osv_query(path, package, ecosystem, timeout)


def update_osv_query(path, package, ecosystem="PyPI", timeout=15):
    body = json.dumps({"package": {"name": package, "ecosystem": ecosystem}}).encode("utf-8")
    request = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    database = load_database(path)
    advisories = database.setdefault("advisories", [])
    for item in payload.get("vulns", []) or []:
        advisories.append({"id": item.get("id"), "summary": item.get("summary", ""),
                           "modified": item.get("modified"), "source": "OSV",
                           "package": package, "ecosystem": ecosystem})
    database["advisories"] = list({item.get("id"): item for item in advisories if item.get("id")}.values())
    database["updated_at"] = time.time()
    database["source"] = "https://osv.dev"
    save_database(path, database)
    return database

