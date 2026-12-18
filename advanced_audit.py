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
import stat
from pathlib import Path


MAX_HASH_BYTES = 64 * 1024 * 1024


def sha256_file(path, max_bytes=MAX_HASH_BYTES):
    path = Path(path)
    # Open once, then fstat the SAME descriptor and read through it. The previous
    # path.stat() + separate open() was a TOCTOU window: the file (or a symlink) could
    # be swapped between the size check and the read. Using the fd for both closes it,
    # and S_ISREG refuses to hash directories/FIFOs/sockets reached via the name.
    with path.open("rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing to hash non-regular file: {path}")
        if info.st_size > max_bytes:
            raise ValueError(f"refusing to hash oversized file: {path}")
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(path), "size": info.st_size, "sha256": digest.hexdigest()}


def _record_symlink(info, candidate):
    """Note a symlink instead of hashing through it (which would follow an arbitrary
    target the operator did not intend and reintroduce a TOCTOU)."""
    if info is None or len(info.setdefault("symlinks_skipped", [])) >= 1000:
        return
    try:
        target = os.readlink(str(candidate))
    except OSError:
        target = None
    info["symlinks_skipped"].append({"path": str(candidate), "target": target})


def _iter_files(path, info=None):
    """Yield the regular files under path, in a stable order, without loading the whole tree.

    Symlinks are NOT followed or hashed - they are recorded in info so a tampered
    link is visible to the operator rather than silently hashing whatever it points at.
    """
    if path.is_symlink():
        _record_symlink(info, path)
    elif path.is_file():
        yield path
    elif path.is_dir():
        for root, directories, names in os.walk(str(path), followlinks=False):
            directories.sort()
            for name in sorted(names):
                candidate = Path(root) / name
                if candidate.is_symlink():
                    _record_symlink(info, candidate)
                elif candidate.is_file():  # skips sockets, FIFOs and broken links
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
        for candidate in _iter_files(Path(raw), info):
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


# port -> product name, used to turn an endpoint's listener list into the "services"
# shape match_cve_advisories expects, so advisory matching is fed real detected
# software instead of an empty list. Version-dependent matching still needs a
# versioned inventory, but the plumbing is now wired end to end.
LISTENER_PRODUCT = {
    21: "ftp", 22: "openssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 465: "smtps", 587: "smtp", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2375: "docker", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5672: "rabbitmq", 5900: "vnc", 6379: "redis",
    8080: "http", 8443: "https", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}


def services_from_listeners(listeners):
    """Map detected listeners to advisory-matchable service records."""
    services = []
    for listener in listeners or []:
        try:
            port = int(listener.get("port"))
        except (TypeError, ValueError):
            continue
        product = LISTENER_PRODUCT.get(port)
        if product:
            services.append({"service": product, "product": product, "port": port,
                             "address": listener.get("address")})
    return services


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
            # Match the product on whole tokens, not as a substring: `wanted in product`
            # let advisory "http" match service "https" and "ssh" match "openssh".
            product_tokens = re.split(r"[^a-z0-9]+", product)
            product_matches = bool(wanted) and (wanted == product or wanted in product_tokens)
            if product_matches and threshold and _version_lt(current, threshold):
                results.append({"cve": advisory.get("cve", "unknown"),
                                "product": product, "version": version,
                                "evidence": f"{product} {version} < {advisory['below']}",
                                "confidence": "MEDIUM"})
    return results


def _version_tuple(value):
    match = re.findall(r"\d+", str(value))
    return tuple(int(item) for item in match[:4]) if match else ()


def _version_lt(current, threshold):
    """Compare two version tuples, right-padding the shorter one with zeros.

    Plain tuple comparison is wrong here: (8,) < (8, 0) is True in Python, so a
    service reported as version "8" would be flagged vulnerable against an advisory
    for "below 8.0" even though they are the same release."""
    length = max(len(current), len(threshold))
    padded_current = current + (0,) * (length - len(current))
    padded_threshold = threshold + (0,) * (length - len(threshold))
    return padded_current < padded_threshold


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
    # A duplicate IP means the SAME address answered from TWO DIFFERENT MACs
    # (a real conflict / spoof). Counting identical rows flagged a normal
    # duplicated ARP entry as an anomaly - a false positive.
    macs_by_ip = {}
    for row in arp_rows or []:
        ip = str(row.get("ip", ""))
        mac = str(row.get("mac", "")).lower()
        if ip and mac:
            macs_by_ip.setdefault(ip, set()).add(mac)
    duplicate_ips = sorted(ip for ip, macs in macs_by_ip.items() if len(macs) > 1)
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


def listener_identity(item):
    """Identify a listener by where it binds (address:port), NOT by PID.

    The PID changes every time a service restarts, so including it made the agent
    report a "Suspicious" change on every redis/sshd restart. Address+port is the
    stable identity for change detection."""
    if isinstance(item, dict):
        return f"{item.get('address')}:{item.get('port')}"
    return str(item)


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

