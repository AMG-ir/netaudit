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


def run_readonly_command(command, timeout=8):
    """Run a fixed inventory command and return text; never invoke a shell."""
    if not command or not isinstance(command, (list, tuple)):
        return ""
    try:
        result = subprocess.run(list(command), capture_output=True, text=True,
                               timeout=timeout, check=False, shell=False,
                               encoding="utf-8", errors="replace")
        return (result.stdout or "") + (result.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return ""


def _available(command):
    return shutil.which(command) is not None


def collect_snapshot(timeout=8):
    """Collect local listeners, processes, services and persistence evidence."""
    system = platform.system().lower()
    snapshot = {"platform": system, "listeners": [], "processes": [],
                "services": [], "startup": [], "scheduled_tasks": [],
                "collection_warnings": []}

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
            snapshot["processes"] = run_readonly_command(["ps", "-eo", "pid,user,comm,args"], timeout).splitlines()
        if _available("systemctl"):
            snapshot["services"] = run_readonly_command(["systemctl", "list-units", "--type=service", "--all", "--no-pager"], timeout).splitlines()
        snapshot["scheduled_tasks"] = collect_unix_persistence()
    return snapshot


def parse_unix_listeners(text):
    listeners = []
    pattern = re.compile(r"(?:LISTEN|UNCONN).*?\s(?:\*|0\.0\.0\.0|\[::\]|::):([0-9]+)")
    for line in str(text).splitlines():
        match = pattern.search(line)
        if match:
            listeners.append({"address": "*", "port": int(match.group(1)), "pid": None})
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
    for warning in snapshot.get("collection_warnings", []):
        findings.append({"severity": "INFO", "port": None,
                         "title": "Endpoint inventory incomplete", "evidence": warning,
                         "fix": "Install the platform inventory tools or run with appropriate read-only permissions.",
                         "confidence": "HIGH", "category": "coverage",
                         "source": "read-only-endpoint-audit"})
    return findings


def audit_local_endpoint(timeout=8):
    snapshot = collect_snapshot(timeout)
    return {"snapshot": snapshot, "findings": analyze_snapshot(snapshot),
            "mode": "read-only", "exploitation": False,
            "limitations": [
                "Indicators require analyst verification and are not proof of a backdoor.",
                "File reputation, signatures and memory-only malware need additional trusted tooling.",
            ]}

