"""Glue layer connecting packet capture, IDS rules, SQLite and enforcement."""

from __future__ import annotations

import threading
import time

import firewall_adapters
import ids_engine
import ids_storage
import packet_capture


class IDSAgent:
    def __init__(self, database_path, mode="detect", allowlist=None, enforce=False):
        if mode == "enforce" and not enforce:
            raise ValueError("enforce mode requires explicit enforce=True")
        self.db_path = database_path
        self.engine = ids_engine.IDSEngine(
            mode=mode, allowlist=allowlist,
            enforcer=firewall_adapters.FirewallEnforcer(enforce=enforce) if enforce else None,
        )
        self.stop_event = threading.Event()
        self.thread = None

    def handle_event(self, event):
        alerts = self.engine.ingest(event)
        db = ids_storage.open_store(self.db_path)
        try:
            for alert in alerts:
                ids_storage.save_alert(db, alert)
        finally:
            db.close()
        return alerts

    def run_capture(self, interface=None, count=0):
        packet_capture.capture_events(interface=interface, count=count, callback=self.handle_event)

    def start(self, interface=None, count=0):
        if self.thread and self.thread.is_alive():
            return False
        self.stop_event.clear()
        self.thread = threading.Thread(target=self.run_capture, args=(interface, count), daemon=True)
        self.thread.start()
        return True

    def stop(self):
        self.stop_event.set()
        return True

    def summary(self):
        db = ids_storage.open_store(self.db_path)
        try:
            alerts = ids_storage.list_alerts(db, 1000)
        finally:
            db.close()
        by_severity = {}
        for alert in alerts:
            by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
        return {"mode": self.engine.mode, "alerts": len(alerts),
                "severity": by_severity, "engine": self.engine.export_state()}

