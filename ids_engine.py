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

# Strings that mean "not set" when a normalized event carries auth_failed as text.
# bool("false") is True in Python, so a raw bool() cast turned the literal string
# "false" into a counted authentication failure.
_FALSE_STRINGS = {"", "false", "0", "no", "off", "none", "null"}


def _as_bool(value):
    """Coerce a flag to a real boolean, treating common false-y *strings* as False."""
    if isinstance(value, str):
        return value.strip().lower() not in _FALSE_STRINGS
    return bool(value)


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
        self.allowlist = {str(item) for item in (allowlist or [])}
        # Baseline (constructor) values kept separately so apply_rules() can rebuild
        # the effective state from scratch each call - otherwise removing/disabling a
        # saved rule would leave its allowlist/threshold behind until restart.
        self.base_allowlist = set(self.allowlist)
        self.enforcer = enforcer
        self.window_seconds = max(10, int(window_seconds))
        self.threshold = max(3, int(threshold))
        self.base_threshold = self.threshold
        self.block_ttl = max(10, int(block_ttl))
        self.cooldown_seconds = max(1, int(cooldown_seconds))
        self.events = deque(maxlen=10000)
        self.sources = defaultdict(deque)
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
        if src in self.allowlist:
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

    def _rules(self, src, dst, event, history):
        alerts = []
        port = int(event["dst_port"])
        auth_failed = _as_bool(event.get("auth_failed"))
        # Port sweep = many DISTINCT ports against the SAME destination in the window.
        # Counting unique ports across all destinations flagged ordinary fan-out traffic
        # (one host reaching several servers on several ports) as a scan.
        dst_ports = {port for _t, port, d, _f, _pr in history if d == dst}
        if len(dst_ports) >= self.threshold:
            alerts.append(Alert("NET-PORT-SWEEP", "HIGH", src, "Possible port sweep",
                                {"unique_ports_on_destination": len(dst_ports), "destination": dst,
                                 "window_seconds": self.window_seconds}, "HIGH"))
        all_ports = {port for _t, port, _d, _f, _pr in history}
        if len(history) >= self.threshold * 2 and len(all_ports) <= 2:
            alerts.append(Alert("NET-CONNECTION-BURST", "MEDIUM", src, "Connection burst",
                                {"events": len(history), "ports": sorted(all_ports)}, "MEDIUM"))
        # Beaconing must be periodicity to a SINGLE destination. Using the whole
        # per-source history let a host talking to several servers on a normal
        # cadence look like one periodic beacon.
        dst_history = [entry for entry in history if entry[2] == dst]
        if len(dst_history) >= 8 and self._is_periodic(dst_history):
            alerts.append(Alert("NET-BEACONING", "MEDIUM", src, "Periodic outbound connection pattern",
                                {"events": len(dst_history), "destination": dst}, "MEDIUM"))
        metadata = str(event.get("metadata", ""))[:4096]
        if int(event["dst_port"]) == 53 and len(metadata) >= 180:
            alerts.append(Alert("DNS-TUNNEL-INDICATOR", "HIGH", src, "Potential DNS tunneling",
                                {"metadata_length": len(metadata), "destination": dst}, "LOW"))
        # Brute force = repeated AUTH FAILURES against one destination AND service
        # (dst:port:protocol). Aggregating across ports (or across TCP/UDP sharing a
        # port number) let unrelated failures add up into a false brute-force.
        proto = str(event.get("protocol", "tcp")).lower()
        failures = sum(1 for _t, p, d, af, pr in history
                       if af and d == dst and p == port and pr == proto)
        if auth_failed and failures >= 5:
            alerts.append(Alert("AUTH-BRUTE-FORCE", "HIGH", src, "Repeated authentication failures",
                                {"failures": failures, "destination": f"{dst}:{port}"}, "HIGH"))
        if int(event["dst_port"]) in SUSPICIOUS_PORT_SET:
            alerts.append(Alert("NET-SUSPICIOUS-PORT", "MEDIUM", src, "Connection to suspicious service port",
                                {"destination": f"{dst}:{event['dst_port']}", "protocol": event["protocol"]}, "MEDIUM"))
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
            threshold = self.base_threshold
            for rule in rules or []:
                rule_id = rule.get("rule_id")
                if rule_id and not rule.get("enabled", True):
                    disabled.add(rule_id)
                if rule_id:
                    action = str(rule.get("action", "")).strip().lower()
                    if action in ("alert", "block", "monitor"):
                        rule_actions[rule_id] = action
                for address in rule.get("allowlist", []) or []:
                    allowlist.add(str(address))
                if rule_id in ("NET-PORT-SWEEP", "NET-CONNECTION-BURST") and rule.get("threshold"):
                    try:
                        threshold = min(threshold, max(3, int(rule["threshold"])))
                    except (TypeError, ValueError):
                        pass
            self.disabled_rules = disabled
            self.rule_actions = rule_actions
            self.allowlist = allowlist
            self.threshold = threshold

    @staticmethod
    def _is_periodic(history):
        times = [entry[0] for entry in list(history)[-8:]]
        intervals = [b - a for a, b in zip(times, times[1:])]
        if not intervals:
            return False
        average = sum(intervals) / len(intervals)
        variance = sum((item - average) ** 2 for item in intervals) / len(intervals)
        return average >= 1 and math.sqrt(variance) <= max(1.0, average * 0.15)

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

