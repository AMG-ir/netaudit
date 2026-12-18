"""Payload-light protocol indicators for IDS correlation."""

from __future__ import annotations

import re


def inspect_metadata(event):
    """Inspect bounded metadata/text supplied by a capture adapter."""
    text = str(event.get("metadata", ""))[:4096]
    port = int(event.get("dst_port", 0))
    # The SSH version banner ("SSH-1.99-...") is sent by the SERVER, so it arrives on
    # the reverse-direction packet where the SSH port is the SOURCE, not the
    # destination. Checking only dst_port meant the legacy-SSH rule essentially never
    # fired; match either direction.
    src_port = int(event.get("src_port", 0))
    alerts = []
    if (port in (22, 2222) or src_port in (22, 2222)) and re.search(r"SSH-1\.\d", text, re.I):
        alerts.append({"rule_id": "SSH-LEGACY-PROTOCOL", "severity": "HIGH", "title": "Legacy SSH protocol", "confidence": "HIGH"})
    # Only plaintext HTTP ports. 443 carries TLS: its ciphertext is effectively
    # random bytes and would occasionally match the pattern by chance (a HIGH false
    # positive roughly once per ~10k packets). Inspecting encrypted traffic as text
    # is meaningless, so 443 is excluded here.
    if port in (80, 8080, 8000) and re.search(r"(?:union\s+select|\.\./|<script|cmd=|powershell)", text, re.I):
        alerts.append({"rule_id": "HTTP-SUSPICIOUS-PATTERN", "severity": "HIGH", "title": "Suspicious HTTP request pattern", "confidence": "MEDIUM"})
    if port == 53 and len(text) > 180:
        alerts.append({"rule_id": "DNS-LONG-QUERY", "severity": "MEDIUM", "title": "Potential DNS tunneling indicator", "confidence": "LOW"})
    if port in (445, 139) and re.search(r"(?:null\s+session|anonymous|smb1)", text, re.I):
        alerts.append({"rule_id": "SMB-WEAK-NEGOTIATION", "severity": "MEDIUM", "title": "Weak SMB negotiation indicator", "confidence": "LOW"})
    # NTLM is the STANDARD RDP authentication mechanism, so matching the bare token
    # "ntlm" flagged essentially every normal RDP session as weak. Only genuinely
    # legacy/degraded negotiation strings are indicators now.
    if port in (3389, 3390) and re.search(r"(?:legacy|exported\s+domain|fips\s+disabled)", text, re.I):
        alerts.append({"rule_id": "RDP-WEAK-AUTH", "severity": "MEDIUM", "title": "Weak RDP authentication indicator", "confidence": "LOW"})
    return alerts

