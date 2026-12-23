"""Detection-first IDS/IPS engine.

This module consumes normalized connection events. It is intentionally safe by
default: no firewall mutation occurs unless an explicit enforcement adapter is
provided and the engine is put into ``enforce`` mode. Blocks are temporary and
auditable so a caller can roll them back.
"""

from __future__ import annotations

import ipaddress
import threading
import time
import uuid
import math
from collections import defaultdict, deque
from dataclasses import dataclass

import security_audit

MODES = ("detect", "recommend", "temporary-block", "enforce")

# Single source of truth for "suspicious service ports" - reuse the scanner's table
# instead of a diverging hardcoded tuple, so the IDS and the endpoint audit agree.
SUSPICIOUS_PORT_SET = frozenset(security_audit.SUSPICIOUS_PORTS)

# Well-known destination ports -> service label, used only for the dashboard's
# protocol/service chart. Unmapped ports fall back to "port/<n>". This is a display
# hint derived from the port number, NOT a protocol confirmation.
PORT_SERVICE = {
    20: "FTP-D", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3",
    111: "RPC", 123: "NTP", 135: "MSRPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "TLS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "Printer", 587: "SMTP",
    636: "LDAPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 1900: "SSDP/UPnP",
    2049: "NFS", 2375: "Docker", 3306: "MySQL", 3389: "RDP", 5060: "SIP",
    5061: "SIPS", 5353: "mDNS", 5432: "Postgres", 5672: "AMQP", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 8883: "MQTTS",
    9200: "Elastic", 11211: "Memcached", 27017: "Mongo",
}

# Only recognised tokens are accepted for a boolean flag. bool("garbage") is True in
# Python, so a lenient cast silently turned any unrecognized string into a counted
# auth-failure / an enabled rule. Unknown strings now raise instead.
_TRUE_STRINGS = {"true", "1", "yes", "on", "y", "t"}
_FALSE_STRINGS = {"", "false", "0", "no", "off", "none", "null", "n", "f"}


def _as_bool(value):
    """Strictly coerce a boolean flag; an unrecognized string raises ValueError."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUE_STRINGS:
            return True
        if low in _FALSE_STRINGS:
            return False
        raise ValueError(f"invalid boolean value: {value!r}")
    return bool(value)


def _shannon_entropy(text):
    """Bits per character of ``text``. Encoded tunnel payloads (base32/hex/random
    subdomains) have high entropy; ordinary hostnames and DNS answers do not."""
    if not text:
        return 0.0
    counts = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _dns_tunnel_signal(metadata, qname=None):
    """Decide whether a DNS event's metadata looks like tunneling, and why.

    The old detector fired on raw length alone, so a normal large answer was
    indistinguishable from an encoded exfiltration channel. This adds an entropy +
    label-shape signal: a long single label (>= 30 chars, no dots) is the classic
    base32/hex subdomain used by dnscat2/iodine. It stays a LOW-confidence
    *indicator* (never proof) so the enforcement self-DoS guard still applies.

    When the capture parsed the real query name (`qname`), entropy is measured over the
    longest actual label - meaningful, because wire-format DNS has no dots. Without a
    parsed name we fall back to the raw-metadata heuristic (unchanged behavior).
    Returns ``(suspect, evidence)``."""
    text = str(qname or metadata or "")
    if not text:
        return False, {}
    # Trim to the printable run that resembles a query name; ignore binary framing.
    labels = [seg for seg in text.replace("\x00", "").split(".") if seg]
    longest = max((len(seg) for seg in labels), default=0)
    if qname:
        longest_text = max(labels, key=len, default="")
        entropy = _shannon_entropy(longest_text)
    else:
        entropy = _shannon_entropy(text)
    long_total = len(text) >= 180                 # legacy length trigger
    encoded_label = longest >= 30 and entropy >= 3.5  # base32/hex subdomain
    suspect = long_total or encoded_label
    if not suspect:
        return False, {}
    return True, {"metadata_length": len(text), "longest_label": longest,
                  "entropy": round(entropy, 2), "labels": len(labels), "parsed": bool(qname),
                  "trigger": "encoded-label" if encoded_label and not long_total else "length"}


# One source reaching many DISTINCT destinations on the SAME port in the window is a
# horizontal scan / worm spread, which the per-destination port-sweep rule does not see.
HORIZONTAL_SCAN_MIN_DESTINATIONS = 15

# Rules that describe a src<->dst relationship across many ports/events; their cooldown
# key must NOT include the current port, otherwise every new destination port yields a
# fresh key and one logical finding floods the alert log (cooldown is defeated).
AGGREGATE_RULES = {"NET-PORT-SWEEP", "NET-CONNECTION-BURST", "NET-BEACONING",
                   "NET-HORIZONTAL-SCAN"}

# Ports a normal client hits on MANY distinct hosts during ordinary browsing. Treating
# fan-out on these as a "horizontal scan / worm spread" is a false positive, so they are
# excluded from the same-port-many-hosts rule (which targets server ports like 445/3389).
HORIZONTAL_SCAN_EGRESS_PORTS = {80, 443, 8080, 8443, 53}

# Cap per-source event history length so a high-rate or non-advancing-clock flood cannot
# grow one deque without bound (the dict-size cap alone does not limit a single deque).
MAX_EVENTS_PER_SOURCE = 5000


def _norm_allow(ip):
    """Normalize an address for allowlist comparison: strip any IPv6 %zone and lower-case.

    packet_capture already lowercases and strips zones, but allowlist entries are typed
    by the operator (and events can arrive from other callers), so both sides are
    normalized here or an IPv6/zone entry would never match."""
    return str(ip).split("%", 1)[0].strip().lower()


@dataclass
class Alert:
    rule_id: str
    severity: str
    source: str
    title: str
    evidence: dict
    confidence: str = "MEDIUM"
    action: str = "none"

    def as_dict(self):
        return {"id": uuid.uuid4().hex, "rule_id": self.rule_id,
                "severity": self.severity, "source": self.source,
                "title": self.title, "evidence": self.evidence,
                "confidence": self.confidence, "action": self.action,
                "created": time.time()}


class MemoryEnforcer:
    """Auditable in-memory adapter used by dry-run and tests."""
    def __init__(self):
        self.blocks = {}
        self.lock = threading.Lock()

    def block(self, address, ttl):
        with self.lock:
            self.blocks[address] = time.time() + ttl
        return True

    def unblock(self, address):
        with self.lock:
            self.blocks.pop(address, None)
        return True


class IDSEngine:
    def __init__(self, mode="detect", allowlist=None, enforcer=None,
                 window_seconds=60, threshold=20, block_ttl=300, cooldown_seconds=30):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode = mode
        self.allowlist = {_norm_allow(item) for item in (allowlist or [])}
        # Baseline (constructor) values kept separately so apply_rules() can rebuild
        # the effective state from scratch each call - otherwise removing/disabling a
        # saved rule would leave its allowlist/threshold behind until restart.
        self.base_allowlist = set(self.allowlist)
        self.enforcer = enforcer
        self.window_seconds = max(10, int(window_seconds))
        self.threshold = max(3, int(threshold))
        self.base_threshold = self.threshold
        # Sweep and burst keep INDEPENDENT effective thresholds so configuring one
        # rule cannot silently change the other's sensitivity (apply_rules rebuilds
        # both from base_threshold each call).
        self.sweep_threshold = self.threshold
        self.burst_threshold = self.threshold
        self.block_ttl = max(10, int(block_ttl))
        self.cooldown_seconds = max(1, int(cooldown_seconds))
        self.events = deque(maxlen=10000)
        self.max_events_per_source = MAX_EVENTS_PER_SOURCE
        self.sources = defaultdict(lambda: deque(maxlen=self.max_events_per_source))
        self.alerts = deque(maxlen=5000)
        self.last_alert = {}
        # Rules the operator disabled through the dashboard (rule_id set). Loaded
        # via apply_rules() so saved rules actually influence detection instead of
        # being write-only.
        self.disabled_rules = set()
        # Per-rule action the operator chose (rule_id -> "alert"|"block"|"monitor").
        # Loaded via apply_rules() so the stored action is honored: "monitor" and
        # "alert" cap enforcement (never block), while "block"/unconfigured defers to
        # the global mode. Rebuilt from scratch each apply_rules() call.
        self.rule_actions = {}
        # Hard caps so a long-running agent cannot grow these unbounded:
        # `sources` (one deque per distinct src) and `last_alert` (one entry per
        # dedupe key) previously had no ceiling at all.
        self.max_sources = 10000
        self.max_last_alert = 10000
        # Track the last event time per source so the cap evicts the LEAST-recently-seen
        # source (LRU), not the one that merely happened to be inserted first.
        self._source_last = {}
        self.lock = threading.Lock()

    def ingest(self, event):
        """Analyze one normalized event without inspecting payload contents."""
        required = ("timestamp", "src_ip", "dst_ip", "dst_port", "protocol")
        if not isinstance(event, dict) or any(key not in event for key in required):
            raise ValueError("event requires timestamp, src_ip, dst_ip, dst_port and protocol")
        src = str(event["src_ip"])
        dst = str(event["dst_ip"])
        protocol = str(event["protocol"]).lower()
        try:
            ipaddress.ip_address(src)
            ipaddress.ip_address(dst)
            port = int(event["dst_port"])
            now = float(event["timestamp"])
        except (ValueError, TypeError):
            raise ValueError("invalid source/destination IP, port or timestamp")
        # Validate the fields that detection logic depends on, not just the source.
        if not 1 <= port <= 65535:
            raise ValueError("destination port must be between 1 and 65535")
        if protocol not in ("tcp", "udp"):
            raise ValueError("protocol must be tcp or udp")
        if not math.isfinite(now) or now <= 0:
            raise ValueError("timestamp must be a finite positive number")
        if _norm_allow(src) in self.allowlist:
            return []
        # `now` is already the validated float(event["timestamp"]) from above; no
        # need to re-read it here (the old reassignment was dead).
        auth_failed = _as_bool(event.get("auth_failed"))
        with self.lock:
            self.events.append(dict(event))
            history = self.sources[src]
            self._source_last[src] = now
            # (timestamp, dst_port, dst_ip, auth_failed, protocol) - the destination,
            # the auth-failure flag and the protocol are needed so sweep/brute-force are
            # computed per destination and per service, and TCP failures on a port are
            # not merged with UDP failures on the same port number.
            history.append((now, port, dst, auth_failed, protocol))
            while history and now - history[0][0] > self.window_seconds:
                history.popleft()
            alerts = self._rules(src, dst, event, history)
            new_records = []
            for alert in alerts:
                # Aggregate rules span many ports; keying them by the current port
                # would defeat the cooldown (one alert per new dest port). Per-port
                # rules (brute-force, suspicious-port) keep the port in the key.
                if alert.rule_id in AGGREGATE_RULES:
                    dedupe_key = (src, alert.rule_id, dst)
                else:
                    dedupe_key = (src, alert.rule_id, dst, port)
                previous_alert = self.last_alert.get(dedupe_key)
                if previous_alert is not None and now - previous_alert < self.cooldown_seconds:
                    continue
                self.last_alert[dedupe_key] = now
                record = alert.as_dict()
                record["risk_score"] = self._risk_score(alert, history, event)
                record["status"] = "Needs Review"
                record["action"] = self._action(src, record)
                self.alerts.append(record)
                new_records.append(record)
            self._enforce_bounds(now)
            return new_records

    def _enforce_bounds(self, now):
        """Cap the per-source history and the dedupe cache so long-running use
        cannot grow them without limit. Caller must hold self.lock."""
        while len(self.sources) > self.max_sources:
            # Evict the least-recently-seen source, not the first-inserted one.
            lru = min(self._source_last, key=self._source_last.get) if self._source_last else next(iter(self.sources))
            self.sources.pop(lru, None)
            self._source_last.pop(lru, None)
        if len(self.last_alert) > self.max_last_alert:
            stale = [key for key, stamp in self.last_alert.items()
                     if now - stamp > self.cooldown_seconds * 2]
            for key in stale:
                del self.last_alert[key]
            # Expired-only pruning is not enough: with a burst of fresh keys none
            # would be expired yet the dict could still exceed the cap. Enforce a
            # hard ceiling by dropping the oldest remaining entries.
            if len(self.last_alert) > self.max_last_alert:
                overflow = len(self.last_alert) - self.max_last_alert
                for key, _stamp in sorted(self.last_alert.items(), key=lambda kv: kv[1])[:overflow]:
                    del self.last_alert[key]

    # ---- Detection rules (registry) ------------------------------------------
    # Each detector is a small, independently testable function returning zero or more
    # Alerts. Adding a new detection = one method + one entry in _DETECTORS; the loop,
    # the disabled-rule filter and the alert/dedupe plumbing never change.
    def _detect_port_sweep(self, src, dst, event, history, port, proto):
        # Many DISTINCT ports against the SAME destination in the window. Counting
        # unique ports across all destinations flagged ordinary fan-out as a scan.
        dst_ports = {p for _t, p, d, _f, _pr in history if d == dst}
        if len(dst_ports) >= self.sweep_threshold:
            return [Alert("NET-PORT-SWEEP", "HIGH", src, "Possible port sweep",
                          {"unique_ports_on_destination": len(dst_ports), "destination": dst,
                           "window_seconds": self.window_seconds}, "HIGH")]
        return []

    def _detect_connection_burst(self, src, dst, event, history, port, proto):
        # Per-destination (consistent with sweep): a burst to ONE host on few ports,
        # not the source's total across every server.
        dst_history = [entry for entry in history if entry[2] == dst]
        dst_ports = {p for _t, p, _d, _f, _pr in dst_history}
        if len(dst_history) >= self.burst_threshold * 2 and len(dst_ports) <= 2:
            return [Alert("NET-CONNECTION-BURST", "MEDIUM", src, "Connection burst",
                          {"events": len(dst_history), "destination": dst,
                           "ports": sorted(dst_ports)}, "MEDIUM")]
        return []

    def _detect_beaconing(self, src, dst, event, history, port, proto):
        # Periodicity to a SINGLE destination; a host polling several servers on a
        # normal cadence must not be folded into one beacon.
        dst_history = [entry for entry in history if entry[2] == dst]
        if len(dst_history) >= 8 and self._is_periodic(dst_history):
            return [Alert("NET-BEACONING", "MEDIUM", src, "Periodic outbound connection pattern",
                          {"events": len(dst_history), "destination": dst}, "MEDIUM")]
        return []

    def _detect_dns_tunnel(self, src, dst, event, history, port, proto):
        if port != 53:
            return []
        suspect, info = _dns_tunnel_signal(str(event.get("metadata", ""))[:4096],
                                           qname=event.get("dns_qname"))
        if suspect:
            info["destination"] = dst
            # LOW confidence by design: an indicator, never proof. Keeps it out of the
            # enforcement path (self-DoS guard skips non HIGH/MEDIUM signals).
            return [Alert("DNS-TUNNEL-INDICATOR", "HIGH", src, "Potential DNS tunneling",
                          info, "LOW")]
        return []

    def _detect_brute_force(self, src, dst, event, history, port, proto):
        # Repeated AUTH FAILURES against one destination AND service (dst:port:proto).
        # Fires on the accumulated count, not requiring the current event to itself be
        # a failure, so a success that follows five failures still reports the burst.
        failures = sum(1 for _t, p, d, af, _pr in history
                       if af and d == dst and p == port and _pr == proto)
        if failures >= 5:
            return [Alert("AUTH-BRUTE-FORCE", "HIGH", src, "Repeated authentication failures",
                          {"failures": failures, "destination": f"{dst}:{port}"}, "HIGH")]
        return []

    def _detect_suspicious_port(self, src, dst, event, history, port, proto):
        if port in SUSPICIOUS_PORT_SET:
            return [Alert("NET-SUSPICIOUS-PORT", "MEDIUM", src, "Connection to suspicious service port",
                          {"destination": f"{dst}:{port}", "protocol": event["protocol"]}, "MEDIUM")]
        return []

    def _detect_horizontal_scan(self, src, dst, event, history, port, proto):
        # One source reaching many DISTINCT hosts on the SAME port = network sweep /
        # worm spread, which the per-destination port-sweep rule cannot see. Ordinary
        # client browsing fans out to many hosts on 80/443, so those are excluded.
        if port in HORIZONTAL_SCAN_EGRESS_PORTS:
            return []
        dsts = {d for _t, p, d, _f, _pr in history if p == port}
        if len(dsts) >= HORIZONTAL_SCAN_MIN_DESTINATIONS:
            return [Alert("NET-HORIZONTAL-SCAN", "HIGH", src, "Same port reached many distinct hosts",
                          {"port": port, "distinct_destinations": len(dsts)}, "MEDIUM")]
        return []

    _DETECTORS = (_detect_port_sweep, _detect_connection_burst, _detect_beaconing,
                  _detect_dns_tunnel, _detect_brute_force, _detect_suspicious_port,
                  _detect_horizontal_scan)

    def _rules(self, src, dst, event, history):
        port = int(event["dst_port"])
        proto = str(event.get("protocol", "tcp")).lower()
        alerts = []
        for detector in self._DETECTORS:
            alerts.extend(detector(self, src, dst, event, history, port, proto))
        if self.disabled_rules:
            alerts = [a for a in alerts if a.rule_id not in self.disabled_rules]
        return alerts

    def apply_rules(self, rules):
        """Load operator-saved dashboard rules into the live engine.

        Rebuilt from the baseline every call, so a rule that is removed or
        disabled stops taking effect immediately (no restart needed). A rule's
        ``threshold`` only influences the sweep/burst detection it belongs to;
        unrelated rules cannot silently change overall sensitivity."""
        with self.lock:
            disabled = set()
            rule_actions = {}
            allowlist = set(self.base_allowlist)
            sweep_threshold = self.base_threshold
            burst_threshold = self.base_threshold
            for rule in rules or []:
                rule_id = rule.get("rule_id")
                if rule_id and not rule.get("enabled", True):
                    disabled.add(rule_id)
                if rule_id:
                    action = str(rule.get("action", "")).strip().lower()
                    if action in ("alert", "block", "monitor"):
                        rule_actions[rule_id] = action
                for address in rule.get("allowlist", []) or []:
                    allowlist.add(_norm_allow(address))
                if rule_id in ("NET-PORT-SWEEP", "NET-CONNECTION-BURST") and rule.get("threshold"):
                    try:
                        value = max(3, int(rule["threshold"]))
                    except (TypeError, ValueError):
                        continue
                    # Each rule only tunes its own detector's sensitivity.
                    if rule_id == "NET-PORT-SWEEP":
                        sweep_threshold = min(sweep_threshold, value)
                    else:
                        burst_threshold = min(burst_threshold, value)
            self.disabled_rules = disabled
            self.rule_actions = rule_actions
            self.allowlist = allowlist
            self.sweep_threshold = sweep_threshold
            self.burst_threshold = burst_threshold
            # Keep self.threshold as the base for any external reader/back-compat.
            self.threshold = self.base_threshold

    @staticmethod
    def _is_periodic(history):
        """Robust periodicity: median interval + median absolute deviation (MAD).

        Mean/variance let a single irregular gap inflate the spread and mask a real
        beacon, or (conversely) a burst with one even spacing look periodic. Median +
        MAD is outlier-resistant. Requires a sustained cadence (>= 4 intervals) with a
        low relative jitter."""
        times = sorted(entry[0] for entry in list(history)[-10:])
        intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(intervals) < 4:
            return False
        ordered = sorted(intervals)
        mid = len(ordered) // 2
        median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
        if median < 1:
            return False
        # A beacon is a SUSTAINED cadence: most intervals must sit close to the median.
        # (A mean/variance or MAD-only test is fooled by clustered pairs, e.g. four
        # 1-second gaps among 7/30/48-second ones still has median 1 and MAD 0.)
        tolerance = max(1.0, median * 0.25)
        consistent = sum(1 for iv in intervals if abs(iv - median) <= tolerance)
        return consistent >= 0.7 * len(intervals)

    @staticmethod
    def _risk_score(alert, history, event):
        base = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 40, "LOW": 20, "INFO": 5}.get(alert.severity, 0)
        confidence = {"HIGH": 1.0, "MEDIUM": 0.75, "LOW": 0.45}.get(alert.confidence, 0.6)
        repetition = min(20, max(0, len(history) - 3) * 2)
        return round(min(100, base * confidence + repetition), 1)

    def _action(self, src, record):
        # Per-rule action chosen by the operator. "monitor" and "alert" cap the
        # response so a rule the operator marked informational can never mutate the
        # firewall, even when the engine runs in an enforcement mode. "block" (or no
        # configured action) defers to the global mode below, preserving prior behavior.
        rule_action = self.rule_actions.get(record.get("rule_id"))
        if rule_action == "monitor":
            return "monitor"
        if rule_action == "alert" and self.mode in ("temporary-block", "enforce"):
            return "alert-only"
        if self.mode == "detect":
            return "alert-only"
        if self.mode == "recommend":
            return "block-recommended"
        # Self-DoS guard: never mutate the firewall for a LOW/INFO-confidence signal.
        # Several detections (DNS tunneling, SMB/RDP indicators) are LOW confidence by
        # design; blocking on them could cut off legitimate traffic / this host itself.
        if record.get("confidence") not in ("HIGH", "MEDIUM"):
            return f"{self.mode}-skipped:low-confidence"
        if self.mode == "temporary-block":
            if self.enforcer:
                # Report the ACTUAL result: if the adapter's block() returns False
                # (e.g. nft failed), do not claim a block that did not happen.
                if self.enforcer.block(src, self.block_ttl):
                    return f"temporary-block:{self.block_ttl}s"
                return "temporary-block-failed"
            # Nothing was actually blocked - report that honestly instead of
            # claiming a temporary block the caller can never roll back.
            return "temporary-block-skipped:no-adapter"
        if self.mode == "enforce":
            if not self.enforcer:
                return "enforce-skipped:no-adapter"
            if self.enforcer.block(src, self.block_ttl):
                return f"enforced-block:{self.block_ttl}s"
            return "enforce-failed"
        return "none"

    def rollback(self, address):
        if self.enforcer:
            return self.enforcer.unblock(str(address))
        return False

    def export_state(self):
        with self.lock:
            return {"mode": self.mode, "allowlist": sorted(self.allowlist),
                    "event_count": len(self.events), "alerts": list(self.alerts),
                    "enforcement": bool(self.enforcer)}

    def flow_analytics(self, top=12):
        """Rolling flow view built from the in-memory source history.

        Reflects only what the IDS capture has actually seen within its detection
        window, so it is empty until capture is running - never fabricated. Returns
        protocol/service counts (by destination port) and top talkers by source IP.
        Safe to call concurrently and never raises.
        """
        protocols = {}
        talkers = []
        with self.lock:
            for src, history in self.sources.items():
                dests = set()
                flows = 0
                for entry in history:
                    # entry = (timestamp, dst_port, dst_ip, auth_failed, protocol)
                    try:
                        port = int(entry[1])
                    except (ValueError, TypeError, IndexError):
                        continue
                    dests.add(entry[2])
                    label = PORT_SERVICE.get(port, f"port/{port}")
                    protocols[label] = protocols.get(label, 0) + 1
                    flows += 1
                talkers.append({"ip": src, "flows": flows, "destinations": len(dests)})
        proto_list = [{"name": name, "count": count} for name, count in
                      sorted(protocols.items(), key=lambda kv: kv[1], reverse=True)][:top]
        talker_list = sorted(talkers, key=lambda t: (t["flows"], t["destinations"]),
                             reverse=True)[:top]
        return {"protocols": proto_list, "top_talkers": talker_list,
                "sources_seen": len(talkers), "active": bool(talkers)}

