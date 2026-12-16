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


MODES = ("detect", "recommend", "temporary-block", "enforce")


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
        self.enforcer = enforcer
        self.window_seconds = max(10, int(window_seconds))
        self.threshold = max(3, int(threshold))
        self.block_ttl = max(10, int(block_ttl))
        self.cooldown_seconds = max(1, int(cooldown_seconds))
        self.events = deque(maxlen=10000)
        self.sources = defaultdict(deque)
        self.alerts = deque(maxlen=5000)
        self.last_alert = {}
        self.lock = threading.Lock()

    def ingest(self, event):
        """Analyze one normalized event without inspecting payload contents."""
        required = ("timestamp", "src_ip", "dst_ip", "dst_port", "protocol")
        if not isinstance(event, dict) or any(key not in event for key in required):
            raise ValueError("event requires timestamp, src_ip, dst_ip, dst_port and protocol")
        src = str(event["src_ip"])
        try:
            ipaddress.ip_address(src)
            port = int(event["dst_port"])
        except (ValueError, TypeError):
            raise ValueError("invalid source IP or destination port")
        if src in self.allowlist:
            return []
        now = float(event.get("timestamp", time.time()))
        with self.lock:
            self.events.append(dict(event))
            history = self.sources[src]
            history.append((now, port))
            while history and now - history[0][0] > self.window_seconds:
                history.popleft()
            alerts = self._rules(src, event, history)
            new_records = []
            for alert in alerts:
                dedupe_key = (src, alert.rule_id, str(event.get("dst_ip")), int(event.get("dst_port", 0)))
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
            return new_records

    def _rules(self, src, event, history):
        unique_ports = {port for _, port in history}
        alerts = []
        if len(unique_ports) >= self.threshold:
            alerts.append(Alert("NET-PORT-SWEEP", "HIGH", src, "Possible port sweep",
                                {"unique_destination_ports": len(unique_ports), "window_seconds": self.window_seconds}, "HIGH"))
        if len(history) >= self.threshold * 2 and len(unique_ports) <= 2:
            alerts.append(Alert("NET-CONNECTION-BURST", "MEDIUM", src, "Connection burst",
                                {"events": len(history), "ports": sorted(unique_ports)}, "MEDIUM"))
        if len(history) >= 8 and self._is_periodic(history):
            alerts.append(Alert("NET-BEACONING", "MEDIUM", src, "Periodic outbound connection pattern",
                                {"events": len(history), "destination": event["dst_ip"]}, "MEDIUM"))
        metadata = str(event.get("metadata", ""))[:4096]
        if int(event["dst_port"]) == 53 and len(metadata) >= 180:
            alerts.append(Alert("DNS-TUNNEL-INDICATOR", "HIGH", src, "Potential DNS tunneling",
                                {"metadata_length": len(metadata), "destination": event["dst_ip"]}, "LOW"))
        if event.get("auth_failed") and len(history) >= 5:
            alerts.append(Alert("AUTH-BRUTE-FORCE", "HIGH", src, "Repeated authentication failures",
                                {"failures": len(history), "destination": event["dst_ip"]}, "HIGH"))
        if int(event["dst_port"]) in (23, 2323, 4444, 5555, 31337):
            alerts.append(Alert("NET-SUSPICIOUS-PORT", "MEDIUM", src, "Connection to suspicious service port",
                                {"destination": f"{event['dst_ip']}:{event['dst_port']}", "protocol": event["protocol"]}, "MEDIUM"))
        return alerts

    @staticmethod
    def _is_periodic(history):
        times = [stamp for stamp, _ in list(history)[-8:]]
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
        if self.mode == "detect":
            return "alert-only"
        if self.mode == "recommend":
            return "block-recommended"
        if self.mode == "temporary-block":
            if self.enforcer:
                self.enforcer.block(src, self.block_ttl)
            return f"temporary-block:{self.block_ttl}s"
        if self.mode == "enforce":
            if not self.enforcer:
                return "enforce-skipped:no-adapter"
            self.enforcer.block(src, self.block_ttl)
            return f"enforced-block:{self.block_ttl}s"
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

