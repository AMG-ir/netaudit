"""Advanced, read-only audit primitives shared by the local agent and reports.

No exploit, packet injection, credential attack, persistence, or file mutation is
performed here.  External CVE data is intentionally supplied by the caller so
the provenance and freshness of an advisory database remain visible.
"""

from __future__ import annotations

import csv
import hashlib
import os
import re
import stat
from collections import Counter
from pathlib import Path

import security_audit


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
    # Baselines come from disk and may be hand-edited or truncated: skip records that are
    # not dicts or lack a path instead of raising KeyError.
    old = {item["path"]: item for item in (previous or []) if isinstance(item, dict) and item.get("path")}
    new = {item["path"]: item for item in (current or []) if isinstance(item, dict) and item.get("path")}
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


def services_from_scan(report):
    """Collect versioned services from a network-scan report for CVE matching.

    Unlike services_from_listeners (agent listeners, which have no version), the scanner's
    banner fingerprinting already produced product+version per port. This is what makes
    advisory matching meaningful on a scan: only services with a real detected version are
    returned, so we never claim a CVE for an unknown version (match_cve_advisories also
    skips them, but this keeps the intent explicit)."""
    services = []
    for host in report.get("hosts", []) or []:
        ip = host.get("ip")
        for port, svc in (host.get("services") or {}).items():
            if not isinstance(svc, dict):
                continue
            version = svc.get("version")
            product = svc.get("product") or svc.get("service")
            if version and product:
                services.append({"product": product, "version": version,
                                 "service": svc.get("service"), "port": port, "host": ip})
    return services


def match_cve_advisories(services, advisories):
    """Match caller-supplied product/version records to local advisories.

    Advisory format: {"product": "OpenSSH", "below": "8.0", "cve": "CVE-..."} and
    optionally "introduced" (first vulnerable version) and/or "last_affected" (inclusive
    upper bound). A version is vulnerable only when it is >= introduced (if given) and
    < below (if given), or <= last_affected (if that is the upper bound). Version matching
    is conservative and numeric; unknown versions never match."""
    results = []
    for service in services or []:
        product = str(service.get("product") or service.get("service") or "").lower()
        version = str(service.get("version") or "")
        current = _version_sortkey(version)
        if not current[0]:
            continue
        for advisory in advisories or []:
            wanted = str(advisory.get("product", "")).lower()
            # Match the product on whole tokens, not as a substring: `wanted in product`
            # let advisory "http" match service "https" and "ssh" match "openssh".
            product_tokens = re.split(r"[^a-z0-9]+", product)
            product_matches = bool(wanted) and (wanted == product or wanted in product_tokens)
            if not product_matches:
                continue
            intro = _version_sortkey(advisory["introduced"]) if advisory.get("introduced") else None
            below = _version_sortkey(advisory["below"]) if advisory.get("below") else None
            last = _version_sortkey(advisory["last_affected"]) if advisory.get("last_affected") else None
            if intro and not _version_ge(current, intro):
                continue  # below the version that introduced the flaw - not affected
            if below:
                vulnerable = _version_lt(current, below)
            elif last:
                vulnerable = _version_le(current, last)
            else:
                vulnerable = False  # no upper bound -> cannot claim a range
            if vulnerable:
                evidence = f"{product} {version}"
                if intro:
                    evidence += f" >= {advisory['introduced']}"
                if below:
                    evidence += f" < {advisory['below']}"
                elif last:
                    evidence += f" <= {advisory['last_affected']}"
                results.append({"cve": advisory.get("cve", "unknown"),
                                "product": product, "version": version,
                                "evidence": evidence, "confidence": "MEDIUM"})
    return results


def _version_tuple(value):
    # Leading numeric-dotted core only: '1.0.0-rc1' -> (1,0,0), not (1,0,0,1).
    core = re.search(r"\d+(?:\.\d+)*", str(value or ""))
    match = re.findall(r"\d+", core.group(0)) if core else []
    return tuple(int(item) for item in match[:8]) if match else ()


def _version_sortkey(value):
    """Comparable key (numeric core, prerelease ordering). The numeric core decides
    first; a prerelease of the same core sorts BELOW the final release, so 1.0.0-rc1
    is correctly treated as older than 1.0.0 (the old code called them equal)."""
    return (_version_tuple(value), _prerelease_key(value))


# Prerelease tag ordering; a final release ranks above every prerelease of the same
# numeric core. Tag words are matched longest-first so 'beta' is not read as 'b'.
_PRE_TAG_RANK = {"dev": 0, "alpha": 1, "a": 1, "pre": 1, "preview": 1,
                 "beta": 2, "b": 2, "rc": 3, "c": 3}


def _prerelease_key(value):
    """(1,) for a final release, (0, tag_rank, tag_number) for a prerelease. Build
    metadata (e.g. '+build5') and distro revisions (e.g. '-1') are ignored, which keeps
    the numeric core authoritative."""
    s = str(value or "")
    core = re.search(r"\d+(?:\.\d+)*", s)
    tail = s[core.end():] if core else ""
    m = re.match(r"\s*[-_.]?\s*(dev|alpha|beta|rc|preview|pre|a|b|c)\.?\s*(\d*)", tail, re.I)
    if m and m.group(1).lower() in _PRE_TAG_RANK:
        return (0, _PRE_TAG_RANK[m.group(1).lower()], int(m.group(2)) if m.group(2) else 0)
    return (1,)


def _version_cmp(a, b):
    """Compare two _version_sortkey tuples, returning -1/0/1. Numeric cores are
    zero-right-padded (8 == 8.0 == 8.0.0), then the prerelease key decides ties so a
    prerelease sorts below its release. Plain tuple compare is wrong: (8,) < (8, 0)."""
    an, ap = a
    bn, bp = b
    length = max(len(an), len(bn))
    pa = an + (0,) * (length - len(an))
    pb = bn + (0,) * (length - len(bn))
    if pa != pb:
        return (pa > pb) - (pa < pb)
    length2 = max(len(ap), len(bp))
    qa = ap + (0,) * (length2 - len(ap))
    qb = bp + (0,) * (length2 - len(bp))
    return (qa > qb) - (qa < qb)


def _version_lt(current, threshold):
    return _version_cmp(current, threshold) < 0


def _version_le(current, threshold):
    return _version_cmp(current, threshold) <= 0


def _version_ge(current, threshold):
    return _version_cmp(current, threshold) >= 0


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


def compare_identity_counts(previous, current, identity):
    """Compare two listings as MULTISETS (instance counts), not sets.

    Set comparison hides a second instance of the same program: when a running
    "nc" spawns another identical "nc", the identity set is unchanged and the
    agent reported nothing. Counting instances makes that visible:
      added         - identities that appeared (count 0 -> n)
      removed       - identities that disappeared (count n -> 0)
      changed_count - identities present in both but with a different number of
                      instances, as {"identity", "from", "to"} records.
    Returns {} when every identity has the same count on both sides."""
    def _counts(items):
        out = Counter()
        for item in map(identity, items or []):
            if item:
                out[item] += 1
        return out

    old, new = _counts(previous), _counts(current)
    added = sorted(new.keys() - old.keys())
    removed = sorted(old.keys() - new.keys())
    changed = [{"identity": key, "from": old[key], "to": new[key]}
               for key in sorted(old.keys() & new.keys()) if old[key] != new[key]]
    if not (added or removed or changed):
        return {}
    result = {"added": added, "removed": removed}
    if changed:
        result["changed_count"] = changed
    return result


def compare_baseline(previous, current):
    previous = previous or {}
    current = current or {}
    changes = {}
    for key in sorted(set(previous) | set(current)):
        if previous.get(key) != current.get(key):
            changes[key] = {"previous": previous.get(key), "current": current.get(key)}
    return changes


# ---- Host Integrity Monitoring (HIM) ------------------------------------------
# Turn the primitives above into a coherent baseline -> verify workflow: capture a
# normalized integrity baseline once, then re-verify a host against it and get a
# structured, reviewable verdict with a weighted risk score. A change is a FACT with
# high confidence; whether it is malicious needs review, so it is framed as "verify",
# never as proof of compromise.

def build_integrity_baseline(files=None, services=None, listeners=None, tasks=None, processes=None):
    """Normalize raw inventory into a comparable host-integrity baseline.

    Everything is reduced to a STABLE identity (PID-free listeners, digit-collapsed
    process names, task/service names, file hashes keyed by path) so re-verification
    does not report spurious changes every time a service restarts."""
    file_map = {}
    for record in files or []:
        path = record.get("path") if isinstance(record, dict) else None
        if path:
            file_map[path] = record.get("sha256")

    def _names(items):
        out = set()
        for item in items or []:
            name = item.get("service") if isinstance(item, dict) else item
            if name:
                out.add(str(name))
        return out

    return {
        "version": 1,
        "files": file_map,
        "services": sorted(_names(services)),
        "listeners": sorted({listener_identity(x) for x in (listeners or [])}),
        "tasks": sorted({t for t in map(task_identity, tasks or []) if t}),
        "processes": sorted({p for p in map(process_identity, processes or []) if p}),
    }


# kind -> (severity, confidence). Severity reflects potential impact; confidence is
# HIGH for the factual change and MEDIUM for process churn (noisier identity).
_INTEGRITY_WEIGHTS = {
    "file_changed": ("HIGH", "HIGH"), "file_added": ("MEDIUM", "HIGH"), "file_removed": ("MEDIUM", "HIGH"),
    "service_added": ("HIGH", "HIGH"), "service_removed": ("MEDIUM", "HIGH"),
    "listener_added": ("MEDIUM", "HIGH"), "listener_removed": ("LOW", "HIGH"),
    "task_added": ("HIGH", "HIGH"), "task_removed": ("LOW", "HIGH"),
    "process_added": ("LOW", "MEDIUM"), "process_removed": ("LOW", "MEDIUM"),
}


def verify_integrity(baseline, files=None, services=None, listeners=None, tasks=None, processes=None):
    """Compare a current snapshot against an integrity baseline.

    Returns a structured verdict: per-category added/removed/changed lists, reviewable
    findings, and a weighted (saturating) risk score reused from the single risk model
    in security_audit. 'status' is 'clean' when nothing changed."""
    current = build_integrity_baseline(files, services, listeners, tasks, processes)
    baseline = baseline or {}
    old_files = baseline.get("files", {}) or {}
    new_files = current["files"]
    added_files = sorted(set(new_files) - set(old_files))
    removed_files = sorted(set(old_files) - set(new_files))
    changed_files = sorted(p for p in set(old_files) & set(new_files) if old_files[p] != new_files[p])

    def _diff(key):
        old = set(baseline.get(key, []) or [])
        new = set(current[key])
        return sorted(new - old), sorted(old - new)

    svc_add, svc_rm = _diff("services")
    lsn_add, lsn_rm = _diff("listeners")
    task_add, task_rm = _diff("tasks")
    proc_add, proc_rm = _diff("processes")

    findings = []

    def _finding(kind, title, items):
        if not items:
            return
        severity, confidence = _INTEGRITY_WEIGHTS[kind]
        shown = ", ".join(str(x) for x in items[:20])
        if len(items) > 20:
            shown += f" (+{len(items) - 20} more)"
        findings.append({"severity": severity, "port": None, "title": title, "evidence": shown,
                         "fix": "Confirm this change is expected; revert or investigate if not",
                         "confidence": confidence, "category": "integrity",
                         "source": "host-integrity-monitor"})

    _finding("file_changed", "Monitored files changed", changed_files)
    _finding("file_added", "New files in monitored set", added_files)
    _finding("file_removed", "Monitored files removed", removed_files)
    _finding("service_added", "New system services", svc_add)
    _finding("service_removed", "System services removed", svc_rm)
    _finding("task_added", "New scheduled tasks", task_add)
    _finding("task_removed", "Scheduled tasks removed", task_rm)
    _finding("listener_added", "New listening sockets", lsn_add)
    _finding("listener_removed", "Listening sockets removed", lsn_rm)
    _finding("process_added", "New processes", proc_add)
    _finding("process_removed", "Processes gone", proc_rm)

    risk = security_audit.compute_risk(findings)
    return {
        "status": "clean" if not findings else "changed",
        "changed": bool(findings),
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "files": {"added": added_files, "removed": removed_files, "changed": changed_files},
        "services": {"added": svc_add, "removed": svc_rm},
        "listeners": {"added": lsn_add, "removed": lsn_rm},
        "tasks": {"added": task_add, "removed": task_rm},
        "processes": {"added": proc_add, "removed": proc_rm},
        "findings": findings,
    }


def build_agent_report(endpoint, files=None, previous_files=None, dns=None, arp_dhcp=None,
                       services=None, advisories=None, integrity_baseline=None):
    file_diff = compare_file_baseline(previous_files, files) if previous_files is not None else None
    cves = match_cve_advisories(services, advisories)
    report = {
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
    # Host Integrity Monitoring: when a baseline is supplied, verify the current
    # snapshot against it and attach a structured verdict.
    if integrity_baseline is not None:
        endpoint = endpoint or {}
        report["host_integrity"] = verify_integrity(
            integrity_baseline, files=files, services=services,
            listeners=endpoint.get("listeners"),
            tasks=endpoint.get("scheduled_tasks") or endpoint.get("tasks"),
            processes=endpoint.get("processes"))
    return report

