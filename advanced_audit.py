"""Advanced, read-only audit primitives shared by the local agent and reports.

No exploit, packet injection, credential attack, persistence, or file mutation is
performed here.  External CVE data is intentionally supplied by the caller so
the provenance and freshness of an advisory database remain visible.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from pathlib import Path


MAX_HASH_BYTES = 64 * 1024 * 1024


def sha256_file(path, max_bytes=MAX_HASH_BYTES):
    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"refusing to hash oversized file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(path), "size": size, "sha256": digest.hexdigest()}


def _iter_files(path):
    """Yield the regular files under path, in a stable order, without loading the whole tree."""
    if path.is_file():
        yield path
    elif path.is_dir():
        for root, directories, names in os.walk(str(path), followlinks=False):
            directories.sort()
            for name in sorted(names):
                candidate = Path(root) / name
                if candidate.is_file():  # skips sockets, FIFOs and broken links
                    yield candidate


def snapshot_files(paths, max_files=5000, info=None):
    """Hash the files under each path, never failing just because a tree is large.

    At most max_files files are hashed, in a stable (sorted) order. Hitting the
    limit used to raise, which aborted the whole snapshot - and killed the agent
    daemon. Now the scan stops, and info (an optional dict) is filled with
    {"max_files", "hashed", "truncated"} so the caller can warn the user.
    """
    records = []
    truncated = False
    for raw in paths:
        for candidate in _iter_files(Path(raw)):
            if len(records) >= max_files:
                truncated = True
                break
            try:
                records.append(sha256_file(candidate))
            except (OSError, ValueError):
                continue
        if truncated:
            break
    if info is not None:
        info.update({"max_files": max_files, "hashed": len(records), "truncated": truncated})
    return records


def compare_file_baseline(previous, current):
    old = {item["path"]: item for item in previous or []}
    new = {item["path"]: item for item in current or []}
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "changed": sorted(path for path in set(old) & set(new)
                          if old[path].get("sha256") != new[path].get("sha256")),
    }


def match_cve_advisories(services, advisories):
    """Match caller-supplied product/version records to local advisories.

    Advisory format: {"product": "OpenSSH", "below": "8.0", "cve": "CVE-..."}.
    Version matching is conservative and numeric; unknown versions never match.
    """
    results = []
    for service in services or []:
        product = str(service.get("product") or service.get("service") or "").lower()
        version = str(service.get("version") or "")
        current = _version_tuple(version)
        if not current:
            continue
        for advisory in advisories or []:
            wanted = str(advisory.get("product", "")).lower()
            threshold = _version_tuple(advisory.get("below", ""))
            if wanted and wanted in product and threshold and current < threshold:
                results.append({"cve": advisory.get("cve", "unknown"),
                                "product": product, "version": version,
                                "evidence": f"{product} {version} < {advisory['below']}",
                                "confidence": "MEDIUM"})
    return results


def _version_tuple(value):
    match = re.findall(r"\d+", str(value))
    return tuple(int(item) for item in match[:4]) if match else ()


def analyze_dns_observations(observations, approved_resolvers=None):
    resolvers = {str(item.get("resolver")) for item in observations or [] if item.get("resolver")}
    approved = {str(item) for item in (approved_resolvers or [])}
    unexpected = sorted(resolvers - approved) if approved else []
    return {"resolver_count": len(resolvers), "resolvers": sorted(resolvers),
            "unexpected_resolvers": unexpected,
            "anomaly": bool(unexpected or len(resolvers) > 3)}


def analyze_arp_dhcp_observations(arp_rows=None, dhcp_rows=None, approved_macs=None):
    approved = {str(item).lower() for item in (approved_macs or [])}
    mac_to_ips = {}
    for row in arp_rows or []:
        mac = str(row.get("mac", "")).lower()
        ip = str(row.get("ip", ""))
        if mac and ip:
            mac_to_ips.setdefault(mac, set()).add(ip)
    rogue = sorted(mac for mac in mac_to_ips if approved and mac not in approved)
    duplicate_ips = sorted(ip for ip, count in Counter(str(row.get("ip")) for row in arp_rows or []).items()
                            if ip and count > 1)
    dhcp_servers = sorted({str(row.get("server")) for row in dhcp_rows or [] if row.get("server")})
    return {"unknown_macs": rogue, "duplicate_ips": duplicate_ips,
            "dhcp_servers": dhcp_servers, "anomaly": bool(rogue or duplicate_ips or len(dhcp_servers) > 1)}


_DIGIT_RUNS = re.compile(r"\d+")
# Linux kernel worker threads rename themselves constantly after the slash
# (kworker/0:1-events, kworker/u8:3-writeback, kworker/R-rcu_gp ...). They are one
# program as far as "what is running" goes.
_KERNEL_WORKER = re.compile(r"kworker/[^\s\]]*")


def process_identity(line):
    """Reduce one raw process-list line to what identifies the program, or None.

    PIDs, memory use and session numbers differ on every snapshot, so comparing
    the raw lines reports a change every single time. Digits inside the command
    name are collapsed too (ksoftirqd/0 and ksoftirqd/3 are the same program), and
    the ever-changing kworker/... kernel threads are folded into one entry.
    """
    text = str(line).strip()
    if not text:
        return None
    if text.startswith('"'):  # Windows: tasklist /fo csv /nh -> "name","pid","session","session#","mem"
        try:
            row = next(csv.reader([text]))
        except (csv.Error, StopIteration):
            return None
        return f"{row[0]} [{row[2]}]" if len(row) >= 3 else (row[0] if row else None)
    parts = text.split(None, 2)  # Unix: "PID USER COMMAND [ARGS]"
    if len(parts) < 3 or not parts[0].isdigit():  # the header line, or something unexpected
        return None
    user, command = parts[1], _KERNEL_WORKER.sub("kworker", parts[2])
    name, _, rest = command.partition(" ")
    return f"{user} {_DIGIT_RUNS.sub('#', name)} {rest}".rstrip()


def task_identity(line):
    """Identify a scheduled task by name only (Windows rows also carry a changing next-run time)."""
    text = str(line).strip()
    if not text:
        return None
    if text.startswith('"'):
        try:
            return next(csv.reader([text]))[0]
        except (csv.Error, StopIteration, IndexError):
            return None
    return text


def compare_identity_sets(previous, current, identity):
    """Compare two listings by identity; returns {} when the same set is present in both."""
    old = {item for item in map(identity, previous or []) if item}
    new = {item for item in map(identity, current or []) if item}
    added, removed = sorted(new - old), sorted(old - new)
    return {"added": added, "removed": removed} if added or removed else {}


def compare_baseline(previous, current):
    previous = previous or {}
    current = current or {}
    changes = {}
    for key in sorted(set(previous) | set(current)):
        if previous.get(key) != current.get(key):
            changes[key] = {"previous": previous.get(key), "current": current.get(key)}
    return changes


def build_agent_report(endpoint, files=None, previous_files=None, dns=None, arp_dhcp=None,
                       services=None, advisories=None):
    file_diff = compare_file_baseline(previous_files, files) if previous_files is not None else None
    cves = match_cve_advisories(services, advisories)
    return {
        "agent": {"mode": "read-only", "platform": os.name, "exploitation": False},
        "endpoint": endpoint,
        "file_integrity": {"current": files or [], "diff": file_diff},
        "cve_matches": cves,
        "dns_analysis": analyze_dns_observations(dns or []),
        "arp_dhcp_analysis": arp_dhcp or analyze_arp_dhcp_observations(),
        "limitations": [
            "CVE accuracy depends on the freshness and provenance of the supplied advisory database.",
            "Network observations cannot prove absence of memory-only or kernel-level malware.",
            "All indicators require analyst verification; no finding is proof of compromise.",
        ],
    }

