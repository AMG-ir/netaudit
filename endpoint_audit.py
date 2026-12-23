"""Read-only local endpoint audit helpers.

The collector uses operating-system inventory commands only.  It does not kill
processes, change services, alter startup entries, or execute discovered files.
Heuristics are deliberately reported as indicators with confidence, never as
proof of malware.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

import security_audit


_SECRET_NAME = r"(?:password|passwd|pass|pwd|secret|token|api[-_]?key|access[-_]?key|auth|authorization|credentials?)"
_SECRET_FLAG_RE = re.compile(r"(?i)(--?" + _SECRET_NAME + r"(?:=|\s+))(\S+)")
_SECRET_ASSIGN_RE = re.compile(r"(?i)(\b[\w.-]*" + _SECRET_NAME + r"[\w.-]*=)(\S+)")
_URL_CREDENTIAL_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
# Locations where an autostart/persistence entry is a common malware technique
# (user-writable or temp paths). Matched only to raise a "verify" indicator.
_SUSPICIOUS_AUTOSTART_RE = re.compile(
    r"(?i)(/tmp/|/var/tmp/|/dev/shm/|\\appdata\\local\\temp|\\windows\\temp\\|\\temp\\|\\downloads\\|/downloads/|/users/.+/downloads/)")


def redact_command_line(line, max_length=300):
    """Best-effort removal of secrets from a process command line.

    Covers --password=x / --token x style options, NAME=value assignments with
    secret-looking names, user:pass@ in URLs, and Bearer/Basic credentials. It
    cannot recognise every convention (for example mysql's -pSECRET), which is
    why command lines are not collected unless explicitly requested.
    """
    text = _SECRET_FLAG_RE.sub(r"\1[REDACTED]", str(line))
    text = _SECRET_ASSIGN_RE.sub(r"\1[REDACTED]", text)
    text = _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]\3", text)
    text = _AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", text)
    return text if len(text) <= max_length else text[:max_length] + "..."


def run_readonly_command(command, timeout=8):
    """Run a fixed inventory command and return text; never invoke a shell."""
    if not command or not isinstance(command, (list, tuple)):
        return ""
    try:
        result = subprocess.run(list(command), capture_output=True, text=True,
                               timeout=timeout, check=False, shell=False,
                               encoding="utf-8", errors="replace")
        # Return stdout only. Appending stderr let a command's warnings (e.g. ss
        # "Netlink error") get concatenated into the data the parsers read, corrupting
        # their output. stderr is intentionally discarded here.
        return result.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _available(command):
    return shutil.which(command) is not None


def parse_lsof_listeners(text):
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` / `lsof -nP -iUDP` output into listeners.

    macOS/BSD has no `ss`, and GNU `netstat -lntup` flags are not valid on BSD netstat;
    `lsof` is the standard tool there. The NAME column holds the local address:port
    (IPv6 bracketed, wildcard as `*:port`), and a TCP listener line ends with `(LISTEN)`.
    The PID is the second column. Header/blank lines are skipped."""
    listeners = []
    seen = set()
    addr_re = re.compile(r"(?:\[(?P<v6>[0-9A-Fa-f:.]+(?:%[^\]]+)?)\]|(?P<v4>\d{1,3}(?:\.\d{1,3}){3}))?:(?P<port>\d+)")
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] == "COMMAND":
            continue
        token = next((p for p in reversed(parts) if ":" in p), "")
        match = addr_re.search(token)
        if not match:
            continue
        address = match.group("v6") or match.group("v4") or "*"
        address = address.split("%", 1)[0]   # drop IPv6 zone/scope id (fe80::1%en0)
        if address in ("*", "0.0.0.0", "::"):
            address = "*"
        port = int(match.group("port"))
        pid = int(parts[1]) if parts[1].isdigit() else None
        key = (address, port, pid)
        if key in seen:
            continue
        seen.add(key)
        listeners.append({"address": address, "port": port, "pid": pid})
    return listeners


def parse_launchctl_services(text):
    """Parse `launchctl list` (columns: PID, Status, Label) into {name, state}.

    A label with a numeric PID is running; `-` means loaded but not running. The header
    row is skipped."""
    out = []
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] != "Label":
            out.append({"name": parts[2], "state": "RUNNING" if parts[0] != "-" else "STOPPED"})
    return out


def collect_macos_startup():
    """List launchd persistence plists (read-only) from the standard macOS locations."""
    items = []
    for directory in ("/Library/LaunchDaemons", "/Library/LaunchAgents",
                      os.path.expanduser("~/Library/LaunchAgents")):
        path = Path(directory)
        try:
            if path.is_dir():
                items.extend(str(child) for child in sorted(path.glob("*.plist")))
        except OSError:
            continue
    return items


def collect_snapshot(timeout=8, include_args=False):
    """Collect local listeners, processes, services and persistence evidence."""
    system = platform.system().lower()
    snapshot = {"platform": system, "listeners": [], "processes": [],
                "services": [], "startup": [], "scheduled_tasks": [],
                "collection_warnings": [],
                "process_arguments": "redacted" if include_args else "not-collected"}

    if system == "windows":
        netstat = run_readonly_command(["netstat.exe", "-ano"], timeout)
        snapshot["listeners"] = security_audit.parse_netstat_listeners(netstat)
        tasklist = run_readonly_command(["tasklist.exe", "/fo", "csv", "/nh"], timeout)
        snapshot["processes"] = [line for line in tasklist.splitlines() if line.strip()]
        services = run_readonly_command(["sc.exe", "query", "state=", "all"], timeout)
        snapshot["services"] = [line.strip() for line in services.splitlines()
                                if "SERVICE_NAME:" in line or "STATE" in line]
        tasks = run_readonly_command(["schtasks.exe", "/query", "/fo", "csv", "/nh"], timeout)
        snapshot["scheduled_tasks"] = [line for line in tasks.splitlines() if line.strip()]
    elif system == "darwin":
        # macOS is BSD-derived: no ss, and GNU netstat flags are invalid. Use lsof for
        # listeners, ps -axo for processes, launchctl for services, and launchd plists
        # for persistence. All read-only; each guarded by tool availability.
        if _available("lsof"):
            tcp = run_readonly_command(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout)
            udp = run_readonly_command(["lsof", "-nP", "-iUDP"], timeout)
            snapshot["listeners"] = parse_lsof_listeners(tcp + "\n" + udp)
        else:
            snapshot["collection_warnings"].append("No lsof command available")
        if _available("ps"):
            if include_args:
                lines = run_readonly_command(["ps", "-axo", "pid,user,comm,args"], timeout).splitlines()
                snapshot["processes"] = [redact_command_line(line) for line in lines]
            else:
                snapshot["processes"] = run_readonly_command(["ps", "-axo", "pid,user,comm"], timeout).splitlines()
        if _available("launchctl"):
            snapshot["services"] = run_readonly_command(["launchctl", "list"], timeout).splitlines()
        snapshot["startup"] = collect_macos_startup()
        snapshot["scheduled_tasks"] = []
    else:
        if _available("ss"):
            listeners = run_readonly_command(["ss", "-lntup"], timeout)
        elif _available("netstat"):
            listeners = run_readonly_command(["netstat", "-lntup"], timeout)
        else:
            listeners = ""
            snapshot["collection_warnings"].append("No ss/netstat command available")
        snapshot["listeners"] = parse_unix_listeners(listeners)
        if _available("ps"):
            if include_args:
                lines = run_readonly_command(["ps", "-eo", "pid,user,comm,args"], timeout).splitlines()
                snapshot["processes"] = [redact_command_line(line) for line in lines]
            else:
                # Command lines routinely contain passwords and tokens, so by
                # default only the PID, owner and command name are recorded.
                snapshot["processes"] = run_readonly_command(["ps", "-eo", "pid,user,comm"], timeout).splitlines()
        if _available("systemctl"):
            snapshot["services"] = run_readonly_command(["systemctl", "list-units", "--type=service", "--all", "--no-pager"], timeout).splitlines()
        snapshot["scheduled_tasks"] = collect_unix_persistence()
        snapshot["startup"] = collect_unix_startup(timeout)
    return snapshot


def parse_unix_listeners(text):
    """Parse `ss -lntup` / `netstat -lntup` output into local listener records.

    The previous regex only matched wildcard bind addresses (`*`, `0.0.0.0`,
    `[::]`), so a service bound to loopback - exactly the Redis/Memcached/DB
    cases this agent is meant to surface - was silently dropped, and the real
    address and owning PID were thrown away. This version keeps the actual
    bind address (including 127.0.0.1 / ::1) and the PID when `ss` reports it.
    """
    listeners = []
    seen = set()
    # Local "address:port" token. IPv6 is bracketed by ss (`[::1]:6379`); IPv4
    # and wildcards are bare. The peer column uses `*` for the port, so the
    # `\d+` requirement keeps this anchored on the local address (first match).
    local_re = re.compile(
        r"(?:^|\s)(?:\[(?P<v6>[0-9A-Fa-f:.]+(?:%[^\]]+)?)\]|(?P<v4>[0-9.]+)|(?P<wild>\*|::)):(?P<port>\d+)")
    pid_re = re.compile(r"pid=(\d+)")
    for line in str(text).splitlines():
        if "LISTEN" not in line and "UNCONN" not in line:
            continue
        match = local_re.search(line)
        if not match:
            continue
        address = match.group("v6") or match.group("v4") or match.group("wild") or "*"
        address = address.split("%", 1)[0]   # drop IPv6 zone/scope id ([fe80::1%eth0]:port)
        if address in ("*", "0.0.0.0", "::", "[::]"):
            address = "*"
        port = int(match.group("port"))
        pid_match = pid_re.search(line)
        pid = int(pid_match.group(1)) if pid_match else None
        key = (address, port, pid)
        if key in seen:
            continue
        seen.add(key)
        listeners.append({"address": address, "port": port, "pid": pid})
    return listeners


def collect_unix_persistence():
    records = []
    for path in ("/etc/crontab", "/etc/cron.d"):
        item = Path(path)
        if item.is_file():
            records.append(str(item))
        elif item.is_dir():
            records.extend(str(child) for child in item.iterdir() if child.is_file())
    return records


def collect_unix_startup(timeout=8):
    """Enumerate common Linux persistence/autostart locations (read-only).

    Previously snapshot["startup"] stayed empty on Linux, so the persistence check was
    effectively a no-op there. This collects enabled systemd units, init.d scripts,
    /etc/rc.local, and per-user autostart .desktop entries. Bounded and best-effort."""
    items = []
    if _available("systemctl"):
        enabled = run_readonly_command(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"], timeout)
        for line in enabled.splitlines():
            name = line.split()[0].strip() if line.split() else ""
            if name:
                items.append({"type": "systemd-enabled", "target": name})
    initd = Path("/etc/init.d")
    if initd.is_dir():
        try:
            items.extend({"type": "init.d", "target": str(child)}
                         for child in sorted(initd.iterdir()) if child.is_file())
        except OSError:
            pass
    rc_local = Path("/etc/rc.local")
    if rc_local.exists():
        items.append({"type": "rc.local", "target": str(rc_local)})
    autostart = Path.home() / ".config" / "autostart"
    if autostart.is_dir():
        try:
            items.extend({"type": "autostart", "target": str(child)}
                         for child in sorted(autostart.glob("*.desktop")))
        except OSError:
            pass
    return items[:500]


def normalize_services(snapshot):
    """Normalize the raw service inventory into comparable {name, state} records.

    Windows `sc query` yields paired SERVICE_NAME:/STATE: lines; Linux
    `systemctl list-units --type=service` yields 'UNIT LOAD ACTIVE SUB DESC'
    (possibly prefixed with a bullet). Returns [{"name","state"}] - the shape a
    stored service baseline and diff_services use."""
    out = []
    if snapshot.get("platform") == "windows":
        current = None
        for line in snapshot.get("services", []):
            name = re.search(r"SERVICE_NAME:\s*(.+)", line)
            if name:
                current = name.group(1).strip()
                continue
            state = re.search(r"STATE\s*:\s*\d+\s+([A-Za-z_]+)", line)
            if state and current:
                out.append({"name": current, "state": state.group(1).upper()})
                current = None
    elif snapshot.get("platform") == "darwin":
        # macOS `launchctl list` -> {name, state} via the dedicated parser.
        out = parse_launchctl_services("\n".join(snapshot.get("services", [])))
    else:
        for line in snapshot.get("services", []):
            parts = line.split()
            idx = next((i for i, p in enumerate(parts) if p.endswith(".service")), None)
            if idx is not None and len(parts) > idx + 2:
                out.append({"name": parts[idx], "state": parts[idx + 2].upper()})
    return out


def _service_finding(severity, title, evidence, fix):
    return {"severity": severity, "port": None, "title": title, "evidence": evidence,
            "fix": fix, "confidence": "HIGH", "category": "service-change",
            "source": "read-only-endpoint-audit"}


def diff_services(current, baseline):
    """Report unexpected changes in system services versus a known baseline.

    `current` / `baseline` are lists of {name, state} (see normalize_services). The
    change itself is a high-confidence FACT, but whether it is malicious needs review
    (a new service is often a routine install), so it is framed as 'verify', never as
    proof of compromise."""
    cur = {s["name"]: s.get("state", "") for s in current if s.get("name")}
    base = {s["name"]: s.get("state", "") for s in baseline if s.get("name")}
    findings = []
    for name in sorted(set(cur) - set(base)):
        findings.append(_service_finding(
            "MEDIUM", "New system service appeared",
            f"Service '{name}' (state {cur[name] or 'unknown'}) is present now but was not in the baseline",
            "Confirm who installed it and whether it is expected on this host"))
    for name in sorted(set(base) - set(cur)):
        findings.append(_service_finding(
            "LOW", "Baseline system service disappeared",
            f"Service '{name}' was in the baseline but is no longer present",
            "Confirm the removal was intentional, not tampering or a crash"))
    for name in sorted(set(cur) & set(base)):
        if cur[name] != base[name]:
            findings.append(_service_finding(
                "LOW", "System service state changed",
                f"Service '{name}' changed state {base[name] or 'unknown'} -> {cur[name] or 'unknown'}",
                "Verify the state change matches expected operations"))
    return findings


def analyze_snapshot(snapshot):
    """Convert local inventory into conservative, reviewable indicators."""
    findings = []
    for listener in snapshot.get("listeners", []):
        port = listener.get("port")
        if port in security_audit.SUSPICIOUS_PORTS:
            severity, title, fix = security_audit.SUSPICIOUS_PORTS[port]
            findings.append({
                "severity": severity, "port": port,
                "title": f"Endpoint indicator: {title}",
                "evidence": f"Local listener on {listener.get('address')}:{port}; PID={listener.get('pid')}",
                "fix": fix + " Confirm the owning executable and its signature.",
                "confidence": "MEDIUM", "category": "endpoint-indicator",
                "source": "read-only-endpoint-audit",
            })
    for item in snapshot.get("startup", []):
        target = str(item.get("target", "")) if isinstance(item, dict) else str(item)
        kind = item.get("type", "startup") if isinstance(item, dict) else "startup"
        if target and _SUSPICIOUS_AUTOSTART_RE.search(target):
            findings.append({
                "severity": "MEDIUM", "port": None,
                "title": "Startup entry points at a user-writable/temp location",
                "evidence": f"{kind}: {target}",
                "fix": "Verify this autostart entry is legitimate; persistence in temp/download "
                       "directories is a common malware technique (not proof of it)",
                "confidence": "LOW", "category": "persistence",
                "source": "read-only-endpoint-audit",
            })
    for warning in snapshot.get("collection_warnings", []):
        findings.append({"severity": "INFO", "port": None,
                         "title": "Endpoint inventory incomplete", "evidence": warning,
                         "fix": "Install the platform inventory tools or run with appropriate read-only permissions.",
                         "confidence": "HIGH", "category": "coverage",
                         "source": "read-only-endpoint-audit"})
    return findings


def audit_local_endpoint(timeout=8, include_args=False, baseline_services=None):
    snapshot = collect_snapshot(timeout, include_args)
    findings = analyze_snapshot(snapshot)
    # Service drift detection: only when the caller supplies a known-good baseline.
    if baseline_services is not None:
        findings += diff_services(normalize_services(snapshot), baseline_services)
    return {"snapshot": snapshot, "findings": findings,
            "mode": "read-only", "exploitation": False,
            "limitations": [
                "Indicators require analyst verification and are not proof of a backdoor.",
                "File reputation, signatures and memory-only malware need additional trusted tooling.",
            ]}

