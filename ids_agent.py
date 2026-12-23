"""Glue layer connecting packet capture, IDS rules, SQLite and enforcement."""

from __future__ import annotations

import threading
import time
import uuid

import firewall_adapters
import ids_engine
import ids_signatures
import ids_storage
import packet_capture


class IDSAgent:
    def __init__(self, database_path, mode="detect", allowlist=None, enforce=False, engine=None):
        if mode == "enforce" and not enforce:
            raise ValueError("enforce mode requires explicit enforce=True")
        self.db_path = database_path
        # The enforcer is created here (not inline) so stop() can release its blocks
        # and start() can recover any left by a previous crashed run. The ledger lives
        # next to the IDS database so temporary firewall state survives for cleanup.
        self.enforcer = (
            firewall_adapters.FirewallEnforcer(
                enforce=enforce, ledger_path=self.db_path + ".blocks.json")
            if enforce else None
        )
        # Allow the dashboard to hand in a shared engine (so /api/ids/summary and the
        # capture thread operate on the same object); otherwise build a private one.
        if engine is not None:
            self.engine = engine
        else:
            self.engine = ids_engine.IDSEngine(
                mode=mode, allowlist=allowlist, enforcer=self.enforcer,
            )
        # One connection, reused across events instead of opening a fresh SQLite
        # handle per packet (the old code paid connect + WAL setup + table check
        # on every single event). check_same_thread lets the capture thread and
        # the dashboard thread share it; a lock serializes access.
        self.db = ids_storage.open_store(self.db_path, check_same_thread=False)
        self.db_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None
        # Per-(src, rule, dst) cooldown for payload-signature alerts, which do not
        # go through the engine's own dedupe. Without it a noisy TLS/HTTP stream
        # could append a HIGH alert on every matching packet.
        self._sig_last = {}
        self.sig_cooldown = 300

    def handle_event(self, event):
        try:
            alerts = self.engine.ingest(event)
        except (ValueError, KeyError, TypeError):
            # ingest validates fields and raises on malformed events; a single bad
            # packet must never propagate into scapy's callback and kill the capture
            # thread. Skip it (and count the drop) instead.
            self.dropped = getattr(self, "dropped", 0) + 1
            return
        # Merge payload-light signature indicators so ids_signatures.inspect_metadata
        # is actually exercised in the live path, not only in tests.
        now = time.time()
        src = str(event.get("src_ip"))
        dst = str(event.get("dst_ip"))
        # The engine already skips allowlisted sources; the signature loop below does
        # NOT go through the engine, so it must honour the allowlist AND the operator's
        # disabled_rules too - otherwise a source/rule the operator excluded still
        # produced alerts. Compare normalized addresses (matches the engine's storage).
        allowed = getattr(self.engine, "allowlist", set())
        disabled = getattr(self.engine, "disabled_rules", set())
        nsrc, ndst = ids_engine._norm_allow(src), ids_engine._norm_allow(dst)
        if nsrc not in allowed and ndst not in allowed:
            for sig in ids_signatures.inspect_metadata(event):
                if sig["rule_id"] in disabled:
                    continue
                key = (src, sig["rule_id"], dst)
                last = self._sig_last.get(key)
                if last is not None and now - last < self.sig_cooldown:
                    continue
                self._sig_last[key] = now
                alerts.append({
                    "id": uuid.uuid4().hex, "rule_id": sig["rule_id"],
                    "severity": sig["severity"], "source": src,
                    "title": sig["title"], "evidence": {"match": "metadata-signature"},
                    "confidence": sig.get("confidence", "LOW"), "action": "alert-only",
                    "created": now,
                })
        # Prune expired cooldown entries, then enforce a hard ceiling so a flood of
        # distinct fresh (src,rule,dst) keys cannot grow the dict without bound.
        if len(self._sig_last) > 5000:
            self._sig_last = {k: v for k, v in self._sig_last.items()
                              if now - v < self.sig_cooldown * 2}
            if len(self._sig_last) > 5000:
                keep = sorted(self._sig_last.items(), key=lambda kv: kv[1])[-5000:]
                self._sig_last = dict(keep)
        with self.db_lock:
            for alert in alerts:
                ids_storage.save_alert(self.db, alert)
        return alerts

    def run_capture(self, interface=None, count=0):
        packet_capture.capture_events(interface=interface, count=count,
                                       callback=self.handle_event, stop_event=self.stop_event)

    def start(self, interface=None, count=0):
        if self.thread and self.thread.is_alive():
            return False
        # If a previous run crashed while enforcing, its temporary drops may still be in
        # the firewall. Clean them up (re-resolved by comment, so only our own rules)
        # before starting this run.
        if self.enforcer is not None:
            self.enforcer.release_stale_blocks(self.db_path + ".blocks.json",
                                               runner=self.enforcer.runner)
        self.stop_event.clear()
        self.thread = threading.Thread(target=self.run_capture, args=(interface, count), daemon=True)
        self.thread.start()
        return True

    def stop(self):
        # Signal the capture loop to end (sniff's stop_filter checks this) and wait
        # for the thread. Do NOT close the DB here: the dashboard Stop button must
        # allow a later Start, which reuses this connection. Closing happens only in
        # close() (dashboard shutdown / context-manager exit).
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=5)
        # Stopping the IDS must not leave firewall blocks behind.
        if self.enforcer is not None:
            self.enforcer.release_all()
        return True

    def close(self):
        with self.db_lock:
            try:
                self.db.close()
            except Exception:  # noqa: BLE001 - already closed / bad state
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def summary(self):
        with self.db_lock:
            alerts = ids_storage.list_alerts(self.db, 1000)
        by_severity = {}
        for alert in alerts:
            by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
        return {"mode": self.engine.mode, "alerts": len(alerts),
                "severity": by_severity, "engine": self.engine.export_state()}
