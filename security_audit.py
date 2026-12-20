"""Safe, evidence-based security audit helpers for NetAudit.

This module deliberately performs detection only.  It never exploits a service,
brute-forces credentials, executes payloads, or attempts persistence.  Network
scans can identify exposure and anomalies; endpoint backdoor detection requires
an explicitly installed, read-only endpoint agent and is kept separate.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter


SUSPICIOUS_PORTS = {
    23: ("HIGH", "Telnet exposure", "Replace Telnet with SSH or isolate it."),
    2323: ("HIGH", "Alternate Telnet exposure", "Investigate the device and disable Telnet."),
    31337: ("HIGH", "Known backdoor-associated port", "Verify the service owner and remove unknown listeners."),
    4444: ("HIGH", "Common remote-control port", "Identify the process and confirm it is authorized."),
    5555: ("HIGH", "Common remote-debug/control port", "Restrict the port and verify the service owner."),
    6666: ("MEDIUM", "Unusual control port", "Confirm that this listener is expected."),
    9001: ("MEDIUM", "Unusual proxy/control port", "Confirm ownership and restrict exposure."),
    12345: ("HIGH", "Backdoor-associated port", "Investigate the service and host immediately."),
}

MANAGEMENT_PORTS = {21, 23, 3389, 5900, 5901, 5985, 5986}
AUDIT_SOURCE = "safe-network-audit"
# Categories generated from the static port tables above. For these, the main
# scanner's verdict on a port wins (see audit_report).
_PORT_TABLE_CATEGORIES = {"backdoor-indicator", "exposure"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Weighted, saturating risk model. Risk is deliberately NOT a raw count of suspicious
# ports: each finding contributes severity x confidence x category through a noisy-OR
# that saturates near 100, so one high-confidence critical outweighs many low-confidence
# port hits, and piling up more low findings cannot linearly inflate the score.
RISK_SEVERITY_WEIGHT = {"CRITICAL": 65, "HIGH": 40, "MEDIUM": 20, "LOW": 8, "INFO": 3}
RISK_CONFIDENCE_FACTOR = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.45}
RISK_CATEGORY_FACTOR = {"backdoor-indicator": 1.25, "change-detection": 1.15,
                        "integrity": 1.15, "exposure": 1.05, "anomaly": 1.0, "coverage": 0.8}
RISK_LEVELS = ((80, "CRITICAL"), (55, "HIGH"), (25, "MEDIUM"), (1, "LOW"))


def _finding_weight(finding):
    severity = str(finding.get("severity", "")).upper()
    base = RISK_SEVERITY_WEIGHT.get(severity, 0)
    if base <= 0:
        return 0.0
    conf = str(finding.get("confidence", "MEDIUM")).upper()
    category = finding.get("category", "anomaly")
    weighted = (base * RISK_CONFIDENCE_FACTOR.get(conf, 0.7)
                * RISK_CATEGORY_FACTOR.get(category, 1.0))
    return min(0.95, weighted / 100.0)


def compute_risk(findings):
    """Return a 0-100 weighted risk score, a level, and a transparent breakdown."""
    residual = 1.0
    contributors = []
    for finding in findings:
        weight = _finding_weight(finding)
        if weight <= 0:
            continue
        residual *= (1.0 - weight)
        contributors.append({
            "weight": round(weight * 100, 1),
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence"),
            "title": finding.get("title"),
        })
    score = int(round(100.0 * (1.0 - residual)))
    level = next((name for threshold, name in RISK_LEVELS if score >= threshold), "NONE")
    contributors.sort(key=lambda c: c["weight"], reverse=True)
    return {"score": score, "level": level, "finding_count": len(contributors),
            "top_contributors": contributors[:5]}


def validate_scope(targets, max_hosts=4096):
    """Validate explicit audit targets and enforce a bounded scope.

    Hostnames are accepted for compatibility with the main scanner; CIDRs and
    literal IPs are checked locally when possible.  Resolution remains the
    scanner's responsibility.
    """
    if not isinstance(targets, (list, tuple)) or not targets:
        raise ValueError("Audit scope must contain at least one target")
    if max_hosts is not None and (not isinstance(max_hosts, int) or max_hosts < 1):
        raise ValueError("Audit max_hosts must be a positive integer")
    estimated = 0
    for raw in targets:
        value = str(raw).strip()
        if not value:
            raise ValueError("Audit scope contains an empty target")
        try:
            network = ipaddress.ip_network(value, strict=False)
            estimated += network.num_addresses
        except ValueError:
            try:
                ipaddress.ip_address(value)
                estimated += 1
            except ValueError:
                # A hostname is bounded to one scanner-resolved target here.
                estimated += 1
    if max_hosts is not None and estimated > max_hosts:
        raise ValueError(f"Audit scope exceeds max_hosts ({estimated} > {max_hosts})")
    return {"targets": [str(item).strip() for item in targets], "estimated_hosts": estimated}


def _finding(severity, port, title, evidence, fix, confidence="MEDIUM", category="anomaly"):
    return {
        "severity": severity,
        "port": port,
        "title": title,
        "evidence": evidence,
        "fix": fix,
        "confidence": confidence,
        "category": category,
        "source": AUDIT_SOURCE,
    }


def audit_host(host, baseline_ports=None):
    """Return deterministic, non-invasive audit findings for one scanned host."""
    findings = []
    ip = host.get("ip", "unknown")
    services = host.get("services") or {}
    ports = set()
    for raw in services:
        try:
            ports.add(int(raw))
        except (TypeError, ValueError):
            continue
    ports.update(int(port) for port in host.get("udp_ports", []) if str(port).isdigit())

    for port in sorted(ports):
        if port in SUSPICIOUS_PORTS:
            severity, title, fix = SUSPICIOUS_PORTS[port]
            findings.append(_finding(severity, port, title,
                                     f"{ip}:{port} responded during a non-exploit probe",
                                     fix, "LOW", "backdoor-indicator"))
        # elif: a port that is already a known suspicious port (23) must not also get a
        # second, differently-rated "management exposed" finding.
        elif port in MANAGEMENT_PORTS:
            findings.append(_finding("MEDIUM", port, "Management service exposed",
                                     f"Management-capable port {port} is reachable from the audit scope",
                                     "Restrict management access to an administration VLAN or VPN.",
                                     "HIGH", "exposure"))

    baseline_ports = set(baseline_ports or [])
    for port in sorted(ports - baseline_ports):
        if baseline_ports:
            findings.append(_finding(
                "MEDIUM", port, "Newly observed network service",
                f"Port {port} was not present in the supplied baseline for {ip}",
                "Confirm the change, identify the owning process, and update the approved baseline.",
                "HIGH", "change-detection"))

    if host.get("discovery") and any("forced:skip-discovery" in str(item)
                                     for item in host["discovery"]):
        findings.append(_finding("INFO", None, "Host discovery was bypassed",
                                 "The host was scanned because skip-discovery was enabled",
                                 "Use hybrid or thorough discovery when validating asset inventory.",
                                 "HIGH", "coverage"))
    return findings


def audit_report(report, changes=None, is_ignored=None):
    """Attach safe audit findings and a compact audit summary to a report.

    The main scanner has already assessed every port it found open. For the
    port-table categories (backdoor-indicator, exposure) the scanner's verdict
    stands: no second finding is added for a port the scanner already reported
    on, so a report never carries two findings for one port with different
    severities. The audit only contributes where the scanner had nothing to say,
    plus change detection against history.

    is_ignored(ip, port) -> bool, if given, suppresses findings the user asked to
    ignore with --ignore, so they cannot come back through the audit pass.
    """
    changes = changes or report.get("changes", []) or []
    all_findings = []
    hosts = report.get("hosts", [])
    for host in hosts:
        baseline = []
        matching = [item for item in changes if item.get("ip") == host.get("ip")]
        if matching:
            baseline = matching[0].get("old_ports", []) or []
        additions = audit_host(host, baseline)
        current = host.get("findings", [])
        existing = {(item.get("title"), item.get("port")) for item in current}
        scanner_ports = {item.get("port") for item in current
                         if item.get("source") != AUDIT_SOURCE and item.get("port") is not None}
        for item in additions:
            port = item.get("port")
            if is_ignored is not None and port is not None and is_ignored(host.get("ip"), port):
                continue
            if item.get("category") in _PORT_TABLE_CATEGORIES and port in scanner_ports:
                continue
            key = (item["title"], port)
            if key not in existing:
                host.setdefault("findings", []).append(item)
                existing.add(key)
                all_findings.append(item)

    counts = Counter(item["severity"] for item in all_findings)
    # Risk is scored over EVERY finding on every host (scanner + audit), not just the
    # audit additions, so it reflects the whole picture - weighted, not a port count.
    all_report_findings = [f for host in hosts for f in host.get("findings", [])]
    report["security_audit"] = {
        "mode": "safe-detection-only",
        "exploitation": False,
        "zero_day_claim": False,
        "finding_count": len(all_findings),
        "severity_counts": {key: counts.get(key, 0) for key in SEVERITY_ORDER},
        "risk": compute_risk(all_report_findings),
        "limitations": [
            "Network evidence cannot prove absence of endpoint backdoors.",
            "Zero-day discovery is not guaranteed; anomalies are reported as indicators only.",
            "Endpoint process, startup, file-integrity and persistence checks require a separate read-only agent.",
        ],
    }
    return report


def parse_netstat_listeners(text):
    """Parse common netstat output into local listener records.

    Captures TCP LISTENING sockets and UDP sockets (with their PID when the
    `-ano`/`-p` output includes it). UDP has no LISTENING state, so it needs its
    own line pattern; previously UDP rows were dropped entirely.
    """
    listeners = []
    # Windows netstat prints LISTENING; netstat on Linux prints LISTEN. Accept both.
    tcp = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTEN(?:ING)?(?:\s+(\d+))?", re.I)
    udp = re.compile(r"^\s*UDP\s+(\S+):(\d+)\s+\S+(?:\s+(\d+))?", re.I)
    for line in str(text).splitlines():
        match = tcp.search(line) or udp.search(line)
        if match:
            listeners.append({"address": match.group(1), "port": int(match.group(2)),
                              "pid": int(match.group(3)) if match.group(3) else None})
    return listeners

