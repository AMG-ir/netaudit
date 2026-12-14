import ipaddress
import platform
import re
import socket
import subprocess
import threading


def validate_scope(targets, max_hosts=4096):
    estimated = 0
    for target in targets:
        try:
            network = ipaddress.ip_network(target, strict=False)
            estimated += network.num_addresses
        except ValueError:
            estimated += 1
    if estimated > max_hosts:
        raise ValueError(f"Scope of {estimated} hosts exceeds max_hosts={max_hosts}")
    return {"targets": targets, "estimated_hosts": estimated}


_MANAGEMENT_PORTS = {22, 23, 3389, 5900, 161}
_REMOTE_CONTROL_PORTS = {4444, 4899, 5555, 6666, 6667, 1337, 31337}


def audit_report(report, history_changes=None):
    history_changes = history_changes or []
    changed_ports = {
        item["ip"]: set(item.get("new_ports", []))
        for item in history_changes
        if item.get("new_ports")
    }
    exploitation_detected = False
    for host in report.get("hosts", []):
        services = host.get("services", {})
        findings = host.setdefault("findings", [])
        for port in services:
            if port in _REMOTE_CONTROL_PORTS:
                findings.append({
                    "severity": "MEDIUM", "port": port,
                    "title": "Common remote-control port",
                    "fix": "Confirm the owning process is expected; firewall if not",
                    "confidence": "LOW", "evidence": "Port number association only",
                })
            if port in _MANAGEMENT_PORTS:
                findings.append({
                    "severity": "MEDIUM", "port": port,
                    "title": "Management service exposed",
                    "fix": "Restrict management ports to a trusted network",
                    "confidence": "MEDIUM", "evidence": "Port reachable from scan source",
                })
        for new_port in changed_ports.get(host.get("ip"), set()):
            findings.append({
                "severity": "LOW", "port": new_port,
                "title": "Newly observed network service",
                "fix": "Confirm this change was expected",
                "confidence": "MEDIUM", "evidence": "Absent from prior history for this host",
            })
    report["security_audit"] = {"exploitation": exploitation_detected}
    return report


def parse_netstat_listeners(text):
    listeners = []
    for line in text.splitlines():
        match = re.search(r"(\d+\.\d+\.\d+\.\d+):(\d+)\s+\S+\s+LISTENING\s+(\d+)", line)
        if match:
            listeners.append({"address": match.group(1), "port": int(match.group(2)),
                               "pid": int(match.group(3))})
    return listeners


def collect_windows_listeners(runner=subprocess.run):
    try:
        result = runner(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=10)
        return parse_netstat_listeners(result.stdout)
    except (OSError, subprocess.SubprocessError):
        return []


def audit_local_endpoint(runner=subprocess.run):
    if platform.system().lower() == "windows":
        return {"listeners": collect_windows_listeners(runner), "collection_warnings": []}
    return {"listeners": [], "collection_warnings": ["Non-Windows endpoint auditing not implemented here"]}
