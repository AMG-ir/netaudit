"""Payload-light protocol indicators for IDS correlation.

Design (per project direction): the *signature catalog* is data, and the *matcher* is
logic. Adding a new signature means appending one row to ``SIGNATURES`` (or calling
``register_signature``) -- the core ``inspect_metadata`` loop never changes, so this
stays decoupled from the IDS engine and can grow independently.

Each rule is a dict:
  rule_id   : stable identifier surfaced to the engine/storage
  ports     : iterable of ports this rule applies to
  direction : "dst"  -> match when the destination port is in ``ports``
              "any"  -> match when either the source OR destination port is in ``ports``
                        (needed for server-sent banners, e.g. SSH, whose port is the SOURCE)
  pattern   : optional case-insensitive regex (string) tested against the text
  min_len   : optional int; matches when len(text) > min_len (for length-only indicators)
  severity / title / confidence : emitted verbatim on a hit

A rule fires when its port test passes AND at least one of (pattern, min_len) matches.
"""

from __future__ import annotations

import re


# Compiled once at import; ``register_signature`` extends this cache for new patterns.
_COMPILED = {}


def _compile(pattern):
    rx = _COMPILED.get(pattern)
    if rx is None:
        rx = re.compile(pattern, re.I)
        _COMPILED[pattern] = rx
    return rx


# --- Signature catalog (data, not logic) -----------------------------------------
SIGNATURES = [
    {
        "rule_id": "SSH-LEGACY-PROTOCOL",
        "ports": (22, 2222),
        "direction": "any",  # the version banner is sent BY the server (src port = 22)
        "pattern": r"SSH-1\.\d",
        "severity": "HIGH",
        "title": "Legacy SSH protocol",
        "confidence": "HIGH",
    },
    {
        # Only plaintext HTTP ports. 443 carries TLS: its ciphertext is effectively
        # random bytes and would occasionally match by chance (a HIGH false positive
        # roughly once per ~10k packets), so it is excluded.
        "rule_id": "HTTP-SUSPICIOUS-PATTERN",
        "ports": (80, 8080, 8000),
        "direction": "dst",
        "pattern": r"(?:union\s+select|\.\./|<script|cmd=|powershell)",
        "severity": "HIGH",
        "title": "Suspicious HTTP request pattern",
        "confidence": "MEDIUM",
    },
    {
        "rule_id": "DNS-LONG-QUERY",
        "ports": (53,),
        "direction": "dst",
        "min_len": 180,
        "severity": "MEDIUM",
        "title": "Potential DNS tunneling indicator",
        "confidence": "LOW",
    },
    {
        "rule_id": "SMB-WEAK-NEGOTIATION",
        "ports": (445, 139),
        "direction": "dst",
        "pattern": r"(?:null\s+session|anonymous|smb1)",
        "severity": "MEDIUM",
        "title": "Weak SMB negotiation indicator",
        "confidence": "LOW",
    },
    {
        # NTLM is the STANDARD RDP authentication mechanism, so matching the bare token
        # "ntlm" flagged essentially every normal RDP session. Only genuinely
        # legacy/degraded negotiation strings are indicators now.
        "rule_id": "RDP-WEAK-AUTH",
        "ports": (3389, 3390),
        "direction": "dst",
        "pattern": r"(?:legacy|exported\s+domain|fips\s+disabled)",
        "severity": "MEDIUM",
        "title": "Weak RDP authentication indicator",
        "confidence": "LOW",
    },
    {
        # Cleartext credential prompt (telnet-class services). Content-based to stay
        # low-FP; the port alone is not treated as a finding.
        "rule_id": "TELNET-CLEARTEXT-AUTH",
        "ports": (23, 2323),
        "direction": "any",
        "pattern": r"(?:login:|password:)",
        "severity": "MEDIUM",
        "title": "Cleartext login prompt (telnet-class)",
        "confidence": "LOW",
    },
    {
        # FTP anonymous / cleartext login success indicator.
        "rule_id": "FTP-ANON-ACCESS",
        "ports": (21,),
        "direction": "any",
        "pattern": r"(?:230\s+login\s+successful|anonymous\s+login|user:\s*anonymous)",
        "severity": "MEDIUM",
        "title": "FTP anonymous access indicator",
        "confidence": "LOW",
    },
]


def register_signature(rule):
    """Add a signature at runtime without editing ``inspect_metadata``.

    Validates the required fields so a malformed rule fails loudly at registration,
    and warms the regex cache. Returns the catalog for chaining.
    """
    for field in ("rule_id", "ports", "direction", "severity", "title", "confidence"):
        if field not in rule:
            raise ValueError(f"signature missing required field: {field}")
    if rule["direction"] not in ("dst", "any"):
        raise ValueError("signature direction must be 'dst' or 'any'")
    if "pattern" not in rule and "min_len" not in rule:
        raise ValueError("signature needs a 'pattern' or 'min_len'")
    if "pattern" in rule:
        _compile(rule["pattern"])  # fail fast on a bad regex
    SIGNATURES.append(rule)
    return SIGNATURES


def _matches(rule, text, dst_port, src_port):
    ports = rule["ports"]
    if rule["direction"] == "any":
        if dst_port not in ports and src_port not in ports:
            return False
    elif dst_port not in ports:
        return False
    pattern = rule.get("pattern")
    min_len = rule.get("min_len")
    hit = False
    if pattern is not None and _compile(pattern).search(text):
        hit = True
    if not hit and min_len is not None and len(text) > min_len:
        hit = True
    return hit


def inspect_metadata(event):
    """Inspect bounded metadata/text supplied by a capture adapter against the catalog."""
    text = str(event.get("metadata", ""))[:4096]
    dst_port = int(event.get("dst_port", 0))
    src_port = int(event.get("src_port", 0))
    alerts = []
    for rule in SIGNATURES:
        if _matches(rule, text, dst_port, src_port):
            alerts.append({
                "rule_id": rule["rule_id"],
                "severity": rule["severity"],
                "title": rule["title"],
                "confidence": rule["confidence"],
            })
    return alerts
