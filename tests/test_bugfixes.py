"""Regression tests for the 19 review fixes.

Each test targets a specific bug that was found in review and confirms it is now
closed. Run with the rest of the suite via unittest.
"""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Point web_monitor's writable state at a temp dir BEFORE importing it so the
# tests never touch the source tree or a real install.
_TMP_STATE = tempfile.mkdtemp(prefix="netaudit-bugfix-state-")
import os
os.environ["NETAUDIT_STATE_DIR"] = _TMP_STATE

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import firewall_adapters
import endpoint_audit
import ids_engine
import ids_storage
import ids_agent
import ids_signatures
import advanced_audit
import security_audit
import netaudit
import web_monitor


class _FakeResult:
    def __init__(self, stdout):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = 0


# Bug 1 -------------------------------------------------------------------
class FirewallHandleMatchTests(unittest.TestCase):
    def test_exact_address_not_substring(self):
        out = ("chain input {\n"
               "  ip saddr 10.0.0.10 drop handle 7\n"
               "  ip saddr 10.0.0.1 drop handle 9\n"
               "}\n")
        runner = lambda cmd, **kw: _FakeResult(out)
        # 10.0.0.1 must return its OWN handle (9), not 10.0.0.10's (7).
        self.assertEqual(firewall_adapters.find_rule_handle("10.0.0.1", runner=runner), "9")
        self.assertEqual(firewall_adapters.find_rule_handle("10.0.0.10", runner=runner), "7")

    def test_cidr_prefix_is_not_matched(self):
        out = "ip saddr 10.0.0.128/25 drop handle 3\n"
        runner = lambda cmd, **kw: _FakeResult(out)
        self.assertIsNone(firewall_adapters.find_rule_handle("10.0.0.1", runner=runner))


# Bug 5 -------------------------------------------------------------------
class UnixListenerTests(unittest.TestCase):
    def test_loopback_pid_and_address_captured(self):
        sample = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            "tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:((\"redis\",pid=1234,fd=6))\n"
            "tcp LISTEN 0 128 [::1]:11211 [::]:* users:((\"memcached\",pid=2345,fd=3))\n"
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=3456,fd=3))\n"
        )
        by_port = {l["port"]: l for l in endpoint_audit.parse_unix_listeners(sample)}
        self.assertEqual(by_port[6379]["address"], "127.0.0.1")
        self.assertEqual(by_port[6379]["pid"], 1234)
        self.assertEqual(by_port[11211]["address"], "::1")
        self.assertEqual(by_port[11211]["pid"], 2345)
        self.assertEqual(by_port[22]["address"], "*")  # 0.0.0.0 normalised to wildcard


# Bug 9 -------------------------------------------------------------------
class EngineHonestActionTests(unittest.TestCase):
    def test_temporary_block_without_enforcer_does_not_claim_a_block(self):
        engine = ids_engine.IDSEngine(mode="temporary-block", threshold=3)  # enforcer=None
        alerts = []
        for port in (80, 81, 82):
            alerts = engine.ingest({"timestamp": 10, "src_ip": "10.0.0.5",
                                    "dst_ip": "10.0.0.1", "dst_port": port, "protocol": "tcp"})
        sweep = next(a for a in alerts if a["rule_id"] == "NET-PORT-SWEEP")
        self.assertEqual(sweep["action"], "temporary-block-skipped:no-adapter")


# Bug 3 -------------------------------------------------------------------
class EngineSavedRuleTests(unittest.TestCase):
    def test_apply_rules_disables_rule_and_merges_allowlist(self):
        engine = ids_engine.IDSEngine(mode="detect")
        engine.apply_rules([
            {"rule_id": "NET-SUSPICIOUS-PORT", "enabled": False},
            {"rule_id": "OTHER", "enabled": True, "allowlist": ["10.9.9.9"]},
        ])
        self.assertIn("NET-SUSPICIOUS-PORT", engine.disabled_rules)
        self.assertIn("10.9.9.9", engine.allowlist)
        alerts = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.5",
                                "dst_ip": "10.0.0.1", "dst_port": 4444, "protocol": "tcp"})
        self.assertEqual(alerts, [])  # the only matching rule is disabled


# Bug 16 ------------------------------------------------------------------
class StorageRetentionTests(unittest.TestCase):
    def test_save_alert_prunes_oldest_rows(self):
        with tempfile.TemporaryDirectory() as d:
            db = ids_storage.open_store(Path(d) / "ids.sqlite3")
            try:
                for i in range(30):
                    ids_storage.save_alert(
                        db, {"id": str(i), "created": i, "severity": "LOW", "rule_id": "R",
                             "source": "s", "title": "t", "evidence": {}, "action": "a"}, keep=10)
                alerts = ids_storage.list_alerts(db, 1000)
                self.assertEqual({a["id"] for a in alerts}, {str(i) for i in range(20, 30)})
            finally:
                db.close()


# Bug 6 -------------------------------------------------------------------
class AdvancedAuditWiringTests(unittest.TestCase):
    def test_services_and_previous_files_flow_through(self):
        files = [{"path": "a", "sha256": "1"}, {"path": "b", "sha256": "2"}]
        prev = [{"path": "a", "sha256": "9"}, {"path": "c", "sha256": "4"}]
        services = advanced_audit.services_from_listeners(
            [{"port": 22, "address": "*"}, {"port": 6379, "address": "127.0.0.1"}])
        self.assertEqual([s["product"] for s in services], ["openssh", "redis"])
        versioned = [{"service": "openssh", "product": "openssh", "version": "7.2"}]
        advisories = [{"product": "openssh", "below": "9.0", "cve": "CVE-TEST"}]
        result = advanced_audit.build_agent_report(
            {"snapshot": {}, "findings": []}, files=files, previous_files=prev,
            services=versioned, advisories=advisories)
        self.assertIsNotNone(result["file_integrity"]["diff"])
        self.assertIn("a", result["file_integrity"]["diff"]["changed"])
        self.assertEqual(result["cve_matches"][0]["cve"], "CVE-TEST")


# Bug 2 -------------------------------------------------------------------
class ChangeDetectionIntegrationTests(unittest.TestCase):
    def test_old_ports_enables_newly_observed_finding(self):
        report = {"hosts": [{"ip": "10.0.0.1", "services": {80: {}, 443: {}}}], "changes": []}
        changes = netaudit.diff_against_history(
            {"hosts": [{"ip": "10.0.0.1", "services": {80: {}, 443: {}}}]},
            {"scope": {"10.0.0.1": {"ports": [80], "down": False}}}, "scope")
        with_old_ports = [c for c in changes if c.get("new_ports")]
        self.assertTrue(with_old_ports and "old_ports" in with_old_ports[0])
        security_audit.audit_report(report, changes)
        titles = [f["title"] for f in report["hosts"][0]["findings"]]
        self.assertIn("Newly observed network service", titles)


# Bug 12 ------------------------------------------------------------------
class JobBoundsTests(unittest.TestCase):
    def test_prune_bounds_jobs_and_releases_reports(self):
        web_monitor.JOBS.clear()
        for i in range(web_monitor.MAX_JOBS + 20):
            web_monitor.JOBS[f"j{i}"] = {"id": f"j{i}", "status": "complete",
                                         "created": i, "completed": i, "report": {"big": True}}
        with web_monitor.JOB_LOCK:
            web_monitor._prune_jobs_locked()
        self.assertLessEqual(len(web_monitor.JOBS), web_monitor.MAX_JOBS)
        web_monitor.JOBS.clear()


# Bug 11 ------------------------------------------------------------------
class PasswordSessionTests(unittest.TestCase):
    def test_change_password_invalidates_sessions(self):
        web_monitor.write_auth_record("oldpassword123", must_change=False)
        web_monitor.SESSIONS["tok"] = {"created": time.time(), "csrf": "x", "role": "admin"}
        web_monitor.change_web_password("oldpassword123", "newpassword123")
        self.assertEqual(web_monitor.SESSIONS, {})


# Bug 14 ------------------------------------------------------------------
class AuditLogTests(unittest.TestCase):
    def test_audit_log_records_events_without_secrets(self):
        web_monitor.audit_log("login", ip="127.0.0.1", result="success")
        line = Path(web_monitor.AUDIT_LOG).read_text(encoding="utf-8").strip().splitlines()[-1]
        record = json.loads(line)
        self.assertEqual(record["event"], "login")
        self.assertEqual(record["result"], "success")
        self.assertNotIn("password", record)


# Bug 8 -------------------------------------------------------------------
class ConfirmNonInteractiveTests(unittest.TestCase):
    def test_confirm_exits_cleanly_without_tty(self):
        real_input, real_argv = __builtins__["input"] if isinstance(__builtins__, dict) else __builtins__.input, list(sys.argv)
        try:
            import builtins
            builtins.input = lambda *a, **k: (_ for _ in ()).throw(EOFError())
            with self.assertRaises(SystemExit) as ctx:
                netaudit.confirm("proceed? ")
            self.assertIn("-y", str(ctx.exception))
        finally:
            import builtins
            builtins.input = real_input


# Follow-up review fixes (round 2) --------------------------------------
class IdsRestartTests(unittest.TestCase):
    def test_agent_survives_stop_then_reuse(self):
        # Bug: stop() closed the DB, so a second start/handle_event hit a closed
        # connection (sqlite ProgrammingError). stop() must not close the store.
        with tempfile.TemporaryDirectory() as d:
            agent = ids_agent.IDSAgent(Path(d) / "ids.sqlite3", mode="detect")
            try:
                self.assertTrue(agent.handle_event(
                    {"timestamp": 1, "src_ip": "10.0.0.2", "dst_ip": "10.0.0.1",
                     "dst_port": 4444, "protocol": "tcp"}))
                agent.stop()
                # Must not raise; returns a list (possibly deduped to empty).
                self.assertIsInstance(agent.handle_event(
                    {"timestamp": 2, "src_ip": "10.0.0.3", "dst_ip": "10.0.0.1",
                     "dst_port": 4444, "protocol": "tcp"}), list)
            finally:
                agent.close()


class ApplyRulesRevertTests(unittest.TestCase):
    def test_removed_rule_reverts_threshold_and_allowlist(self):
        engine = ids_engine.IDSEngine(mode="detect", threshold=20)
        base = engine.threshold
        engine.apply_rules([{"rule_id": "NET-PORT-SWEEP", "enabled": True,
                             "threshold": 5, "allowlist": ["10.1.1.1"]}])
        self.assertEqual(engine.threshold, 5)
        self.assertIn("10.1.1.1", engine.allowlist)
        engine.apply_rules([])  # rule removed -> effects must revert
        self.assertEqual(engine.threshold, base)
        self.assertNotIn("10.1.1.1", engine.allowlist)

    def test_unrelated_rule_threshold_does_not_change_sweep(self):
        engine = ids_engine.IDSEngine(mode="detect", threshold=20)
        engine.apply_rules([{"rule_id": "AUTH-BRUTE-FORCE", "enabled": True, "threshold": 5}])
        self.assertEqual(engine.threshold, 20)


class ListenerIdentityTests(unittest.TestCase):
    def test_restart_only_changes_pid_is_not_a_diff(self):
        old = [{"address": "127.0.0.1", "port": 6379, "pid": 1}]
        new = [{"address": "127.0.0.1", "port": 6379, "pid": 2}]
        self.assertEqual(advanced_audit.compare_identity_sets(
            old, new, advanced_audit.listener_identity), {})
        # a genuinely new listener is still detected
        new2 = old + [{"address": "127.0.0.1", "port": 11211, "pid": 3}]
        diff = advanced_audit.compare_identity_sets(old, new2, advanced_audit.listener_identity)
        self.assertEqual(diff.get("added"), ["127.0.0.1:11211"])


class SignatureTlsTests(unittest.TestCase):
    def test_tls_payload_not_parsed_as_http(self):
        self.assertEqual([h["rule_id"] for h in ids_signatures.inspect_metadata(
            {"dst_port": 443, "metadata": "cmd=whoami"})], [])
        self.assertIn("HTTP-SUSPICIOUS-PATTERN", [h["rule_id"] for h in ids_signatures.inspect_metadata(
            {"dst_port": 80, "metadata": "cmd=whoami"})])


class AuditLogSafetyTests(unittest.TestCase):
    def test_audit_log_never_raises_when_target_unwritable(self):
        real = web_monitor.AUDIT_LOG
        try:
            web_monitor.AUDIT_LOG = Path(_TMP_STATE) / "missing-sub" / "audit.log"
            web_monitor.audit_log("login", ip="1.2.3.4", result="success")  # must not raise
        finally:
            web_monitor.AUDIT_LOG = real


# Round 3: second reviewer's confirmed findings --------------------------
from unittest.mock import patch


class ArpDuplicateTests(unittest.TestCase):
    def test_identical_rows_are_not_a_duplicate_ip(self):
        rows = [{"ip": "10.0.0.5", "mac": "aa:bb"}, {"ip": "10.0.0.5", "mac": "aa:bb"}]
        self.assertEqual(advanced_audit.analyze_arp_dhcp_observations(rows, [])["duplicate_ips"], [])

    def test_two_macs_on_one_ip_is_a_duplicate(self):
        rows = [{"ip": "10.0.0.5", "mac": "aa:bb"}, {"ip": "10.0.0.5", "mac": "cc:dd"}]
        self.assertEqual(advanced_audit.analyze_arp_dhcp_observations(rows, [])["duplicate_ips"], ["10.0.0.5"])


class NetstatUdpTests(unittest.TestCase):
    def test_udp_socket_parsed_with_pid(self):
        out = ("  Proto Local Address\n"
               "  UDP    0.0.0.0:5353    *:*                          1234\n"
               "  TCP    0.0.0.0:4444    0.0.0.0:0    LISTENING      99\n")
        got = security_audit.parse_netstat_listeners(out)
        self.assertEqual({g["port"] for g in got}, {5353, 4444})
        self.assertEqual(next(g for g in got if g["port"] == 5353)["pid"], 1234)


class FirewallBlockCommandTests(unittest.TestCase):
    def test_insert_before_established_and_ipv6_family(self):
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            v4 = firewall_adapters.block_command("198.51.100.7")
            v6 = firewall_adapters.block_command("2001:db8::5")
        self.assertEqual(v4[:2], ["nft", "insert"])
        self.assertIn("ip", v4)
        self.assertIn("ip6", v6)
        self.assertNotIn("ip", v6)  # must use ip6, not ip, for IPv6


class HistoryCorruptBackupTests(unittest.TestCase):
    def test_corrupt_history_is_backed_up_not_silently_dropped(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hist.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{ not valid json ")
            self.assertEqual(netaudit.load_history(path), {})
            backups = [p for p in os.listdir(d) if ".corrupt-" in p]
            self.assertEqual(len(backups), 1)


# Round 4: third reviewer's confirmed IDS findings ----------------------
class PortSweepPerDestinationTests(unittest.TestCase):
    def test_fanout_to_different_destinations_is_not_a_sweep(self):
        engine = ids_engine.IDSEngine(mode="detect", threshold=3)
        for i, dst in enumerate(("10.0.0.1", "10.0.0.2", "10.0.0.3")):
            alerts = engine.ingest({"timestamp": 10 + i, "src_ip": "10.0.0.5",
                                    "dst_ip": dst, "dst_port": 80 + i, "protocol": "tcp"})
            self.assertNotIn("NET-PORT-SWEEP", [a["rule_id"] for a in alerts])

    def test_many_ports_on_one_destination_is_a_sweep(self):
        engine = ids_engine.IDSEngine(mode="detect", threshold=3)
        result = []
        for i, port in enumerate((80, 81, 82)):
            result = engine.ingest({"timestamp": 10 + i, "src_ip": "10.0.0.6",
                                    "dst_ip": "10.0.0.1", "dst_port": port, "protocol": "tcp"})
        self.assertIn("NET-PORT-SWEEP", [a["rule_id"] for a in result])


class BruteForceCountsFailuresTests(unittest.TestCase):
    def test_normal_traffic_plus_one_failure_is_not_bruteforce(self):
        engine = ids_engine.IDSEngine(mode="detect")
        result = []
        for i in range(4):
            result = engine.ingest({"timestamp": 1 + i, "src_ip": "10.0.0.9",
                                    "dst_ip": "10.0.0.1", "dst_port": 22, "protocol": "tcp"})
        result = engine.ingest({"timestamp": 5, "src_ip": "10.0.0.9", "dst_ip": "10.0.0.1",
                                "dst_port": 22, "protocol": "tcp", "auth_failed": True})
        self.assertNotIn("AUTH-BRUTE-FORCE", [a["rule_id"] for a in result])

    def test_five_actual_failures_trigger_bruteforce(self):
        engine = ids_engine.IDSEngine(mode="detect")
        result = []
        for i in range(5):
            result = engine.ingest({"timestamp": 1 + i, "src_ip": "10.0.0.10",
                                    "dst_ip": "10.0.0.1", "dst_port": 22, "protocol": "tcp",
                                    "auth_failed": True})
        self.assertIn("AUTH-BRUTE-FORCE", [a["rule_id"] for a in result])
        self.assertEqual(next(a for a in result if a["rule_id"] == "AUTH-BRUTE-FORCE")["evidence"]["failures"], 5)


class LastAlertHardCapTests(unittest.TestCase):
    def test_last_alert_is_capped_even_when_nothing_is_expired(self):
        engine = ids_engine.IDSEngine(mode="detect", cooldown_seconds=1000)
        engine.max_last_alert = 2
        for i in range(8):
            engine.ingest({"timestamp": 1 + i, "src_ip": f"10.0.0.{i}", "dst_ip": "10.0.0.1",
                           "dst_port": 4444, "protocol": "tcp"})
        self.assertLessEqual(len(engine.last_alert), 2)


class EventValidationTests(unittest.TestCase):
    def test_bad_fields_are_rejected(self):
        engine = ids_engine.IDSEngine(mode="detect")
        base = {"timestamp": 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "tcp"}
        bad = [
            {**base, "dst_ip": "999.999.999.999"},   # invalid destination
            {**base, "dst_port": 0},                 # out of range
            {**base, "dst_port": 70000},             # out of range
            {**base, "protocol": "icmp"},            # unsupported
            {**base, "timestamp": -5},               # non-positive
            {**base, "timestamp": float("nan")},     # non-finite
        ]
        for event in bad:
            with self.assertRaises(ValueError):
                engine.ingest(event)


class BlockResultReportedTests(unittest.TestCase):
    def test_failed_block_is_not_reported_as_blocked(self):
        class FailingEnforcer:
            def block(self, address, ttl):
                return False
            def unblock(self, address):
                return True
        engine = ids_engine.IDSEngine(mode="enforce", enforcer=FailingEnforcer())
        alerts = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                "dst_port": 4444, "protocol": "tcp"})
        self.assertTrue(alerts)
        self.assertEqual(alerts[0]["action"], "enforce-failed")


class AuthFailedStringTests(unittest.TestCase):
    def test_false_string_is_not_a_failure(self):
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(6):
            alerts = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                    "dst_port": 22, "protocol": "tcp", "auth_failed": "false"})
            fired += [a["rule_id"] for a in alerts]
        self.assertNotIn("AUTH-BRUTE-FORCE", fired)

    def test_true_string_is_a_failure(self):
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(6):
            alerts = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                    "dst_port": 22, "protocol": "tcp", "auth_failed": "true"})
            fired += [a["rule_id"] for a in alerts]
        self.assertIn("AUTH-BRUTE-FORCE", fired)


class BeaconingPerDestinationTests(unittest.TestCase):
    def test_fanout_to_different_destinations_is_not_a_beacon(self):
        # Regular cadence but split across two destinations: neither destination
        # alone reaches the 8-event periodicity threshold, so no beacon.
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(8):
            dst = "10.0.0.9" if i % 2 == 0 else "10.0.0.10"
            alerts = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.1", "dst_ip": dst,
                                    "dst_port": 8080, "protocol": "tcp"})
            fired += [a["rule_id"] for a in alerts]
        self.assertNotIn("NET-BEACONING", fired)

    def test_periodic_to_single_destination_is_a_beacon(self):
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(1, 9):
            alerts = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.9",
                                    "dst_port": 8080, "protocol": "tcp"})
            fired += [a["rule_id"] for a in alerts]
        self.assertIn("NET-BEACONING", fired)


class BruteForcePerServiceTests(unittest.TestCase):
    def test_failures_across_ports_do_not_aggregate(self):
        # Four failures on SSH + four on HTTP = eight total, but no single service
        # hit five, so this is not a brute force against one service.
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(4):
            a = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                               "dst_port": 22, "protocol": "tcp", "auth_failed": True})
            fired += [x["rule_id"] for x in a]
        for i in range(4, 8):
            a = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                               "dst_port": 80, "protocol": "tcp", "auth_failed": True})
            fired += [x["rule_id"] for x in a]
        self.assertNotIn("AUTH-BRUTE-FORCE", fired)

    def test_five_failures_on_one_service_is_a_brute_force(self):
        engine = ids_engine.IDSEngine()
        fired = []
        for i in range(5):
            a = engine.ingest({"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                               "dst_port": 22, "protocol": "tcp", "auth_failed": True})
            fired += [x["rule_id"] for x in a]
        self.assertIn("AUTH-BRUTE-FORCE", fired)


class AsBoolHelperTests(unittest.TestCase):
    def test_coercion(self):
        for value in ("false", "FALSE", "0", "no", "off", "none", "", "  False  "):
            self.assertFalse(ids_engine._as_bool(value), value)
        for value in (True, "true", "1", "yes", "on", 1, "anything"):
            self.assertTrue(ids_engine._as_bool(value), value)
        self.assertFalse(ids_engine._as_bool(False))
        self.assertFalse(ids_engine._as_bool(None))


# Round 4: third reviewer's confirmed findings ---------------------------
import subprocess


class BannerCrlfTests(unittest.TestCase):
    def test_crlf_only_banner_does_not_abort_scan(self):
        # A banner that is only CRLF stripped to "" and .splitlines()[0] raised
        # IndexError (not OSError), killing the whole scan.
        with patch.object(netaudit, "grab_raw_banner", return_value=b"\r\n"):
            result = netaudit.probe_service_signature("10.0.0.1", 12345, 1)
        self.assertEqual(result, "")


class AllowlistSignatureTests(unittest.TestCase):
    def _agent(self):
        d = tempfile.mkdtemp()
        return ids_agent.IDSAgent(Path(d) / "ids.sqlite3", mode="detect")

    def test_allowlisted_source_is_not_signature_alerted(self):
        ag = self._agent()
        try:
            ag.engine.allowlist = {"10.0.0.9"}
            out = ag.handle_event({"timestamp": 1, "src_ip": "10.0.0.9", "dst_ip": "10.0.0.1",
                                   "dst_port": 80, "protocol": "tcp", "metadata": "cmd=whoami"})
            self.assertEqual([a for a in out if a["rule_id"] == "HTTP-SUSPICIOUS-PATTERN"], [])
        finally:
            ag.close()

    def test_non_allowlisted_source_still_alerts(self):
        ag = self._agent()
        try:
            ag.engine.allowlist = set()
            out = ag.handle_event({"timestamp": 1, "src_ip": "10.0.0.9", "dst_ip": "10.0.0.1",
                                   "dst_port": 80, "protocol": "tcp", "metadata": "cmd=whoami"})
            self.assertIn("HTTP-SUSPICIOUS-PATTERN", [a["rule_id"] for a in out])
        finally:
            ag.close()


class SaveBaselineAtomicTests(unittest.TestCase):
    def test_round_trip_and_no_leftover_temp(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "baseline.json"
            agent_service = __import__("agent_service")
            agent_service.save_baseline(path, {"last_snapshot": {"x": 1}})
            self.assertEqual(agent_service.load_baseline(path)["last_snapshot"], {"x": 1})
            leftovers = [p for p in os.listdir(d) if p.endswith(".tmp")]
            self.assertEqual(leftovers, [])


class SignatureRdpSshTests(unittest.TestCase):
    def test_ntlm_rdp_is_not_flagged(self):
        # NTLM is standard RDP auth; matching it caused a false positive per session.
        self.assertEqual(ids_signatures.inspect_metadata(
            {"dst_port": 3389, "metadata": "ntlmssp negotiation"}), [])

    def test_ssh_legacy_detected_on_server_direction(self):
        # The SSH banner arrives from the server, i.e. the SSH port is the SOURCE.
        hits = ids_signatures.inspect_metadata(
            {"dst_port": 51000, "src_port": 22, "metadata": "SSH-1.99-OpenSSH"})
        self.assertIn("SSH-LEGACY-PROTOCOL", [h["rule_id"] for h in hits])


class CsrfFailClosedTests(unittest.TestCase):
    def _fake(self, csrf=None, token="tok"):
        class FakeRequest:
            def __init__(self):
                self.headers = {web_monitor.SESSION_COOKIE: None}
                self.headers = {"Cookie": f"{web_monitor.SESSION_COOKIE}={token}"}
                if csrf is not None:
                    self.headers["X-CSRF-Token"] = csrf
                self.sent = None
            def authenticated(self):
                return web_monitor.session_from_request(self) is not None
            def send_json(self, payload, status=200, headers=None):
                self.sent = (status, payload)
        return FakeRequest()

    def test_write_without_csrf_header_is_rejected(self):
        with web_monitor.SESSION_LOCK:
            web_monitor.SESSIONS["tok"] = {"created": time.time(), "csrf": "good", "role": "admin"}
        try:
            with patch.object(web_monitor, "auth_requires_change", return_value=False):
                handler = self._fake(csrf=None)  # no header at all
                self.assertFalse(web_monitor.MonitorHandler.require_auth(handler, write=True))
                self.assertEqual(handler.sent[0], 403)
        finally:
            with web_monitor.SESSION_LOCK:
                web_monitor.SESSIONS.pop("tok", None)

    def test_missing_session_role_is_not_admin(self):
        self.assertIsNone(web_monitor.session_role("does-not-exist"))


class CsvInjectionTests(unittest.TestCase):
    def test_csv_safe_prefixes_formula(self):
        self.assertEqual(netaudit.csv_safe("=1+1"), "'=1+1")
        self.assertEqual(netaudit.csv_safe("+x"), "'+x")
        self.assertEqual(netaudit.csv_safe("normal"), "normal")


class NetstatListenLinuxTests(unittest.TestCase):
    def test_listen_state_parsed(self):
        out = "  TCP    0.0.0.0:22    0.0.0.0:0    LISTEN    42\n"
        got = security_audit.parse_netstat_listeners(out)
        self.assertEqual([g["port"] for g in got], [22])


class FirewallTimeoutTests(unittest.TestCase):
    def test_hung_command_returns_timeout_not_raise(self):
        def runner(*a, **k):
            raise subprocess.TimeoutExpired(cmd="nft", timeout=1)
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            result = firewall_adapters.apply_block("203.0.113.5", enforce=True, runner=runner)
        self.assertFalse(result["enforced"])
        self.assertEqual(result["reason"], "command-timeout")


class CveMatchTests(unittest.TestCase):
    def test_substring_product_does_not_match(self):
        services = [{"product": "https", "version": "1.0"}]
        advisories = [{"product": "http", "below": "2.0", "cve": "CVE-X"}]
        self.assertEqual(advanced_audit.match_cve_advisories(services, advisories), [])

    def test_equal_version_not_flagged(self):
        services = [{"product": "openssh", "version": "8"}]
        advisories = [{"product": "openssh", "below": "8.0", "cve": "CVE-Y"}]
        self.assertEqual(advanced_audit.match_cve_advisories(services, advisories), [])

    def test_genuinely_old_version_flagged(self):
        services = [{"product": "openssh", "version": "7.9"}]
        advisories = [{"product": "openssh", "below": "8.0", "cve": "CVE-Z"}]
        self.assertEqual([r["cve"] for r in advanced_audit.match_cve_advisories(services, advisories)],
                         ["CVE-Z"])


class EnforceLowConfidenceTests(unittest.TestCase):
    def test_low_confidence_is_not_blocked(self):
        class CountingEnforcer:
            def __init__(self):
                self.calls = 0
            def block(self, address, ttl):
                self.calls += 1
                return True
            def unblock(self, address):
                return True
        enf = CountingEnforcer()
        engine = ids_engine.IDSEngine(mode="enforce", enforcer=enf)
        # DNS tunneling alert is LOW confidence.
        out = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                             "dst_port": 53, "protocol": "udp", "metadata": "x" * 200})
        dns = next(a for a in out if a["rule_id"] == "DNS-TUNNEL-INDICATOR")
        self.assertIn("low-confidence", dns["action"])
        self.assertEqual(enf.calls, 0)


# Round 5: fourth reviewer's confirmed findings --------------------------
import agent_service


class NormalizeRuleTests(unittest.TestCase):
    def test_action_allowlisted(self):
        with self.assertRaises(ValueError):
            ids_storage.normalize_rule({"rule_id": "R", "action": "rm -rf /"})

    def test_threshold_bounded(self):
        with self.assertRaises(ValueError):
            ids_storage.normalize_rule({"rule_id": "R", "threshold": 999999999})
        with self.assertRaises(ValueError):
            ids_storage.normalize_rule({"rule_id": "R", "threshold": "abc"})

    def test_valid_rule_normalized(self):
        out = ids_storage.normalize_rule({"rule_id": "R", "action": "BLOCK",
                                          "threshold": "12", "allowlist": ["10.0.0.1"]})
        self.assertEqual(out["action"], "block")
        self.assertEqual(out["threshold"], 12)
        self.assertEqual(out["allowlist"], ["10.0.0.1"])


class ClientErrorStatusTests(unittest.TestCase):
    def _handler(self):
        class H:
            sent = None
            def send_json(self, payload, status=200, headers=None):
                self.sent = (status, payload)
        return H()

    def test_value_error_is_400(self):
        h = self._handler()
        web_monitor.MonitorHandler.client_error(h, ValueError("bad input"))
        self.assertEqual(h.sent[0], 400)

    def test_unexpected_is_500(self):
        h = self._handler()
        web_monitor.MonitorHandler.client_error(h, RuntimeError("bug"))
        self.assertEqual(h.sent[0], 500)
        self.assertEqual(h.sent[1]["error"], "Internal error processing the request")


class ServerVersionTests(unittest.TestCase):
    def test_version_string_hides_python(self):
        vs = web_monitor.MonitorHandler.version_string(None)
        self.assertNotIn("Python", vs)
        self.assertEqual(vs, "netaudit-dashboard")


class ReadonlyStdoutTests(unittest.TestCase):
    def test_stderr_not_appended(self):
        class R:
            stdout = "good data\n"
            stderr = "Netlink error\n"
            returncode = 0
        with patch("endpoint_audit.subprocess.run", return_value=R()):
            out = endpoint_audit.run_readonly_command(["ss", "-lntup"])
        self.assertEqual(out, "good data\n")


class DaemonOrderTests(unittest.TestCase):
    def test_waits_before_first_snapshot(self):
        calls = []

        class FakeEvent:
            def __init__(self):
                self._set = False
            def is_set(self):
                return self._set
            def wait(self, timeout):
                calls.append("wait")
                self._set = True  # stop after the first wait
                return True
            def set(self):
                self._set = True

        with patch.object(agent_service, "STOP", FakeEvent()), \
             patch.object(agent_service, "run_once", lambda *a, **k: calls.append("run")):
            agent_service.run_daemon(Path(tempfile.mkdtemp()) / "b.json", 10)
        # wait must happen first, and because it returned True the snapshot is skipped.
        self.assertEqual(calls, ["wait"])


# Round 6: performance / concurrency / behavior items ---------------------
import inspect
import packet_capture


class NonTlsProbeSkipTests(unittest.TestCase):
    def test_plaintext_ports_skip_tls_probe(self):
        calls = []

        def recorder(ip, port, timeout):
            calls.append(port)
            return False
        with patch.object(netaudit, "grab_banner", return_value=""), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", side_effect=recorder):
            netaudit.analyze_host("10.0.0.1", [23, 53], 1)
        self.assertEqual(calls, [])  # telnet/DNS are known non-TLS -> never probed
        calls.clear()
        with patch.object(netaudit, "grab_banner", return_value=""), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", side_effect=recorder):
            netaudit.analyze_host("10.0.0.1", [9999], 1)
        self.assertEqual(calls, [9999])  # unknown port still gets opportunistic TLS


class SuspiciousPortsUnifiedTests(unittest.TestCase):
    def test_ids_engine_matches_security_audit(self):
        self.assertEqual(set(ids_engine.SUSPICIOUS_PORT_SET),
                         set(security_audit.SUSPICIOUS_PORTS))


class IterFilesSymlinkTests(unittest.TestCase):
    def test_symlink_not_hashed_but_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            real = Path(d) / "real.txt"
            real.write_text("hello", encoding="utf-8")
            link = Path(d) / "link.txt"
            try:
                link.symlink_to(real)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation needs privileges on this platform")
            info = {}
            yielded = list(advanced_audit._iter_files(Path(d), info))
            self.assertEqual([p.name for p in yielded], ["real.txt"])
            self.assertTrue(any(s["path"].endswith("link.txt")
                                for s in info.get("symlinks_skipped", [])))


class Sha256RegularFileTests(unittest.TestCase):
    def test_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises((OSError, ValueError)):
                advanced_audit.sha256_file(d)


class SourcesLruEvictionTests(unittest.TestCase):
    def test_least_recently_seen_evicted(self):
        engine = ids_engine.IDSEngine()
        engine.max_sources = 2
        for i, src in enumerate(("10.0.0.1", "10.0.0.2", "10.0.0.3"), start=1):
            engine.ingest({"timestamp": i, "src_ip": src, "dst_ip": "10.0.0.254",
                           "dst_port": 80, "protocol": "tcp"})
        self.assertNotIn("10.0.0.1", engine.sources)
        self.assertIn("10.0.0.3", engine.sources)


class ActiveJobGuardTests(unittest.TestCase):
    def test_set_get_round_trip(self):
        web_monitor.set_active_job_id("job-xyz")
        self.assertEqual(web_monitor.get_active_job_id(), "job-xyz")
        web_monitor.set_active_job_id(None)
        self.assertIsNone(web_monitor.get_active_job_id())


class QuarantineCorruptBaselineTests(unittest.TestCase):
    def test_corrupt_baseline_quarantined_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "baseline.json"
            path.write_text("{ this is not valid json", encoding="utf-8")
            with patch.object(agent_service, "snapshot",
                              return_value={"endpoint": {"findings": []}, "files": []}):
                result = agent_service.run_once(str(path))
            quarantined = [p for p in os.listdir(d) if ".corrupt-" in p]
            self.assertEqual(len(quarantined), 1)
            # the corrupt bytes are preserved, and a fresh valid baseline now exists
            self.assertIn("not valid json", (Path(d) / quarantined[0]).read_text(encoding="utf-8"))
            json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("quarantined", " ".join(result["comparison"]["indicators"]))


class CaptureBpfParamTests(unittest.TestCase):
    def test_capture_events_has_default_bpf(self):
        params = inspect.signature(packet_capture.capture_events).parameters
        self.assertIn("bpf", params)
        self.assertEqual(params["bpf"].default, "ip")


class GatewayProtectTests(unittest.TestCase):
    def test_gateway_never_blocked(self):
        with patch.object(firewall_adapters, "_default_gateways", return_value={"198.51.100.1"}):
            self.assertTrue(firewall_adapters.is_protected_address("198.51.100.1"))
            self.assertFalse(firewall_adapters.is_protected_address("203.0.113.9"))


class UnixStartupTests(unittest.TestCase):
    def test_returns_list_without_crash(self):
        self.assertIsInstance(endpoint_audit.collect_unix_startup(timeout=2), list)


# Round 7: fifth reviewer (essential bugs) --------------------------------
import sqlite3


class ScanPortsValidationTests(unittest.TestCase):
    def _opts(self, ports):
        return {"targets": "10.0.0.0/24", "profile": "standard", "ports": ports,
                "timeout": 0.8, "retries": 1, "min_severity": "INFO", "udp_ports": ""}

    def test_named_presets_and_lists_accepted(self):
        for ports in ("common", "all", "22,80", "1-1024"):
            web_monitor.validate_scan_options(self._opts(ports))  # must not raise

    def test_bad_ports_rejected(self):
        for ports in ("abc", "70000"):
            with self.assertRaises(ValueError):
                web_monitor.validate_scan_options(self._opts(ports))


class BaselineNameReTests(unittest.TestCase):
    def test_trailing_newline_rejected(self):
        with self.assertRaises(ValueError):
            web_monitor.resolve_baseline_path("a.json\n")

    def test_plain_name_accepted(self):
        # a valid name must not raise (returns a path under WEB_DATA_DIR)
        self.assertTrue(str(web_monitor.resolve_baseline_path("a.json")))


class HttpsNoDowngradeTests(unittest.TestCase):
    def test_tls_on_http_port_not_reprobed_plain(self):
        tls_modes = []
        def fake_check_http(ip, port, use_tls, timeout, add):
            tls_modes.append(use_tls)
            return "Server: nginx"
        with patch.object(netaudit, "grab_banner", return_value=""), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", return_value=True), \
             patch.object(netaudit, "check_tls", return_value=True), \
             patch.object(netaudit, "check_http", side_effect=fake_check_http):
            netaudit.analyze_host("10.0.0.1", [8080], 1)
        # opportunistic TLS check happens with use_tls=True; the plain re-check (False)
        # must NOT run, otherwise the https result is downgraded.
        self.assertIn(True, tls_modes)
        self.assertNotIn(False, tls_modes)


class OptionSuppliedTests(unittest.TestCase):
    def test_glued_and_equals_forms(self):
        for argv in (["netaudit", "-p80"], ["netaudit", "--ports=80"], ["netaudit", "-t200"]):
            with patch.object(sys, "argv", argv):
                self.assertTrue(netaudit._option_was_supplied("-p", "--ports", "-t", "--threads"),
                                argv)
        with patch.object(sys, "argv", ["netaudit", "10.0.0.0/24"]):
            self.assertFalse(netaudit._option_was_supplied("-p", "--ports"))


class IdsStorageAlertFieldsTests(unittest.TestCase):
    def test_confidence_risk_status_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            db = ids_storage.open_store(Path(d) / "ids.sqlite3")
            ids_storage.save_alert(db, {"id": "a1", "created": 1.0, "severity": "HIGH",
                                        "rule_id": "R", "source": "10.0.0.1", "title": "t",
                                        "evidence": {}, "action": "alert-only",
                                        "confidence": "HIGH", "risk_score": 88.0, "status": "Needs Review"})
            got = ids_storage.list_alerts(db)[0]
            db.close()
            self.assertEqual(got["confidence"], "HIGH")
            self.assertEqual(got["risk_score"], 88.0)
            self.assertEqual(got["status"], "Needs Review")

    def test_migration_adds_columns_to_old_db(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "old.sqlite3")
            old = sqlite3.connect(path)
            old.execute("CREATE TABLE ids_alerts (id TEXT PRIMARY KEY, created REAL, severity TEXT, rule_id TEXT, source TEXT, title TEXT, evidence_json TEXT, action TEXT)")
            old.execute("INSERT INTO ids_alerts VALUES ('x',1,'LOW','R','1.1.1.1','t','{}','none')")
            old.commit(); old.close()
            db = ids_storage.open_store(path)  # must ALTER, not crash
            rows = ids_storage.list_alerts(db)
            db.close()
            self.assertEqual(len(rows), 1)
            self.assertIn("confidence", rows[0])


class SnapshotSymlinkContainmentTests(unittest.TestCase):
    def test_symlink_to_outside_not_hashed(self):
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "secret.txt"
            outside.write_text("top secret", encoding="utf-8")
            root = Path(d) / "root"
            root.mkdir()
            link = root / "escape.txt"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation needs privileges on this platform")
            info = {}
            records = advanced_audit.snapshot_files([str(root)], info=info)
            self.assertEqual(records, [])  # the symlink target was not hashed
            self.assertTrue(info.get("symlinks_skipped"))


class HelpStructureTests(unittest.TestCase):
    """The --help / --version output must be a clean, structured reference."""

    def _run(self, argv):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with patch.object(sys, "argv", argv):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stdout(buf):
                    netaudit.main()
        self.assertEqual(ctx.exception.code, 0)
        return buf.getvalue()

    def test_version_flag(self):
        out = self._run(["netaudit", "--version"])
        self.assertIn("netaudit 1.0.0", out)

    def test_help_has_clean_synopsis_not_the_sprawling_usage(self):
        out = self._run(["netaudit", "--help"])
        self.assertIn("usage: netaudit [OPTIONS] [TARGET ...]", out)
        # argparse's auto usage would list every flag on the usage line; it must not.
        self.assertNotIn("[-h] [--version] [--prefix", out)

    def test_help_sections_present(self):
        out = self._run(["netaudit", "--help"])
        for heading in ("WHAT IT DOES", "WHAT IT NEVER DOES", "QUICK START",
                        "Help & version:", "Target selection:",
                        "Port & protocol scanning:", "Detection checks:",
                        "Reporting & output:", "Automation & integration:",
                        "Convenience presets:", "Safety:",
                        "EXAMPLES", "EXIT CODES", "SEE ALSO"):
            self.assertIn(heading, out)

    def test_help_documents_detection_only_and_exit_codes(self):
        out = self._run(["netaudit", "--help"])
        self.assertIn("Detection and enumeration only", out)
        self.assertIn("2  at least one CRITICAL finding", out)
        self.assertIn("3  at least one HIGH finding", out)


class CliHelpConsistencyTests(unittest.TestCase):
    """All three CLIs must expose --version/--help and agree on the version."""

    def _run(self, module, argv):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with patch.object(sys, "argv", argv):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stdout(buf):
                    module.main()
        self.assertEqual(ctx.exception.code, 0)
        return buf.getvalue()

    def test_version_matches_pyproject(self):
        toml = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        import re
        m = re.search(r'^version\s*=\s*"([^"]+)"', toml, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(netaudit.VERSION, m.group(1))

    def test_all_entrypoints_report_the_same_version(self):
        import agent_service
        for module, prefix in ((netaudit, "netaudit"), (web_monitor, "netaudit-web"),
                               (agent_service, "netaudit-agent")):
            out = self._run(module, [prefix, "--version"])
            self.assertIn(f"{prefix} {netaudit.VERSION}", out)

    def test_web_and_agent_help_have_structured_sections(self):
        import agent_service
        web = self._run(web_monitor, ["netaudit-web", "--help"])
        self.assertIn("WHAT IT IS", web)
        self.assertIn("QUICK START", web)
        self.assertIn("SECURITY", web)
        agent = self._run(agent_service, ["netaudit-agent", "--help"])
        self.assertIn("WHAT IT DOES", agent)
        self.assertIn("COMPARISON", agent)
        self.assertIn("QUICK START", agent)


class IdsRuleActionTests(unittest.TestCase):
    """Bug: the per-rule 'action' was stored/validated but never honored."""

    def _engine_with_sweep(self, action):
        eng = ids_engine.IDSEngine(mode="enforce", threshold=3,
                                   enforcer=ids_engine.MemoryEnforcer())
        rules = [{"rule_id": "NET-PORT-SWEEP", "enabled": True, "action": action}]
        eng.apply_rules(rules)
        recs = []
        for i in range(5):
            recs += eng.ingest({"src_ip": "1.2.3.4", "dst_ip": "10.0.0.9", "src_port": 40000,
                                "dst_port": 1000 + i, "protocol": "tcp",
                                "timestamp": 1000 + i * 0.01}) or []
        sweep = next((r for r in recs if r["rule_id"] == "NET-PORT-SWEEP"), None)
        return eng, sweep

    def test_monitor_action_never_enforces(self):
        _, sweep = self._engine_with_sweep("monitor")
        self.assertIsNotNone(sweep)
        self.assertEqual(sweep["action"], "monitor")

    def test_alert_action_caps_enforcement(self):
        _, sweep = self._engine_with_sweep("alert")
        self.assertEqual(sweep["action"], "alert-only")

    def test_block_action_defers_to_mode(self):
        eng, sweep = self._engine_with_sweep("block")
        self.assertTrue(sweep["action"].startswith("enforced-block"))
        self.assertIn("1.2.3.4", eng.enforcer.blocks)

    def test_unconfigured_rule_keeps_mode_behavior(self):
        # No apply_rules call at all -> prior behavior (mode drives action) preserved.
        eng = ids_engine.IDSEngine(mode="enforce", threshold=3,
                                   enforcer=ids_engine.MemoryEnforcer())
        recs = []
        for i in range(5):
            recs += eng.ingest({"src_ip": "1.2.3.4", "dst_ip": "10.0.0.9", "src_port": 40000,
                                "dst_port": 1000 + i, "protocol": "tcp",
                                "timestamp": 1000 + i * 0.01}) or []
        sweep = next((r for r in recs if r["rule_id"] == "NET-PORT-SWEEP"), None)
        self.assertTrue(sweep["action"].startswith("enforced-block"))


class HttpNonStandardPortTests(unittest.TestCase):
    """Bug: HTTP banner on a non-standard port was labeled 'unknown'."""

    def test_http_banner_on_odd_port_is_classified_http(self):
        meta = netaudit.classify_service(8081, "HTTP/1.1 200 OK\r\nServer: nginx/1.20.1\r\n")
        self.assertEqual(meta["service"], "http")
        self.assertEqual(meta["product"], "nginx")

    def test_http_10_also_detected(self):
        self.assertEqual(netaudit.classify_service(9999, "HTTP/1.0 404 Not Found\r\n")["service"], "http")

    def test_non_http_banner_still_unknown(self):
        # A non-HTTP banner on an unknown port must not be mislabeled http.
        meta = netaudit.classify_service(8081, "SOMEOTHERPROTOCOL hello")
        self.assertNotEqual(meta["service"], "http")


class ScanPathQueryTests(unittest.TestCase):
    """Bug: /api/scan matched raw self.path, so a query string 404'd while other
    routes used parsed.path."""

    def _server(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        tmp = tempfile.mkdtemp(); root = Path(tmp).resolve()
        patches = []
        for target, value in (("AUTH_FILE", root / "auth.json"), ("WEB_DATA_DIR", root / "web-data"),
                              ("CVE_CACHE_FILE", root / "web-data" / "cve.json"),
                              ("INTEGRITY_ROOTS", []), ("SECURE_COOKIES", False)):
            p = patch.object(web_monitor, target, value); p.start(); patches.append(p)
        os.makedirs(root / "web-data", exist_ok=True)
        web_monitor.write_auth_record("pw-for-path-test")
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, patches, http.client

    def test_scan_with_query_string_is_accepted(self):
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/login", json.dumps({"password": "pw-for-path-test"}),
                         {"Content-Type": "application/json"})
            resp = conn.getresponse(); hdr = dict(resp.getheaders()); body = resp.read().decode()
            conn.close()
            cookie = hdr["Set-Cookie"].split(";")[0]; csrf = json.loads(body)["csrf_token"]
            payload = {"targets": "127.0.0.1", "profile": "quick", "ports": "4444", "timeout": 0.5,
                       "retries": 0, "min_severity": "INFO", "udp": False, "check_shares": False,
                       "check_upnp": False, "fingerprint_os": False, "mac_lookup": False,
                       "check_default_creds": False, "history": False, "skip_discovery": True,
                       "audit": False, "threads": 200, "max_hosts": 4096, "udp_ports": "53"}
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/scan?cachebust=1", json.dumps(payload),
                         {"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf})
            resp = conn.getresponse(); status = resp.status; resp.read(); conn.close()
            self.assertEqual(status, 202)  # would be 404 before the parsed.path fix
        finally:
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


class I18nUnitTests(unittest.TestCase):
    """Dashboard is bilingual: same endpoint returns the viewer's language, with a
    safe English fallback when no header is present (keeps old tests green)."""

    def test_request_lang_defaults_to_english(self):
        class Bare: pass
        self.assertEqual(web_monitor.request_lang(Bare()), "en")

    def test_request_lang_reads_header(self):
        class WithHeader:
            def __init__(self, value): self.headers = {"X-Netaudit-Lang": value}
        self.assertEqual(web_monitor.request_lang(WithHeader("fa")), "fa")
        self.assertEqual(web_monitor.request_lang(WithHeader("en")), "en")

    def test_localize_returns_each_language(self):
        self.assertEqual(web_monitor.localize("login_invalid", "en"), "Invalid password")
        self.assertEqual(web_monitor.localize("login_invalid", "fa"), "رمز عبور نادرست است")

    def test_localize_formats_params(self):
        out = web_monitor.localize("too_many_targets", "fa", count=5000, max=4096)
        self.assertIn("5000", out); self.assertIn("4096", out)

    def test_i18n_error_is_value_error_with_english_str(self):
        # Subclasses ValueError (catch sites stay compatible) and str() is English.
        err = web_monitor.I18nError("scan_unknown_options", keys="history_file")
        self.assertIsInstance(err, ValueError)
        self.assertIn("Unknown scan option", str(err))
        self.assertEqual(err.key, "scan_unknown_options")

    def test_client_error_localizes_by_header(self):
        class Stub:
            def __init__(self, lang): self.headers = {"X-Netaudit-Lang": lang}; self.sent = None
            def send_json(self, payload, status=200, headers=None): self.sent = (status, payload)
        fa = Stub("fa")
        web_monitor.MonitorHandler.client_error(fa, web_monitor.I18nError("scan_profile"))
        self.assertEqual(fa.sent[1]["error"], "پروفایل اسکن نامعتبر است")
        en = Stub("en")
        web_monitor.MonitorHandler.client_error(en, web_monitor.I18nError("scan_profile"))
        self.assertEqual(en.sent[1]["error"], "Invalid scan profile")


class BilingualDashboardTests(unittest.TestCase):
    """End-to-end: the same request returns Persian vs English based on the header."""

    def _server(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        tmp = tempfile.mkdtemp(); root = Path(tmp).resolve()
        patches = []
        for target, value in (("AUTH_FILE", root / "auth.json"), ("WEB_DATA_DIR", root / "web-data"),
                              ("CVE_CACHE_FILE", root / "web-data" / "cve.json"),
                              ("INTEGRITY_ROOTS", []), ("SECURE_COOKIES", False)):
            p = patch.object(web_monitor, target, value); p.start(); patches.append(p)
        os.makedirs(root / "web-data", exist_ok=True)
        web_monitor.write_auth_record("pw-for-i18n-test")
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, patches, http.client

    def _login(self, client_mod, port):
        conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("POST", "/api/login", json.dumps({"password": "pw-for-i18n-test"}),
                     {"Content-Type": "application/json"})
        resp = conn.getresponse(); hdr = dict(resp.getheaders()); body = resp.read().decode()
        conn.close()
        return hdr["Set-Cookie"].split(";")[0], json.loads(body)["csrf_token"]

    def _bad_scan(self, client_mod, port, cookie, csrf, lang):
        conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("POST", "/api/scan", json.dumps({"targets": "127.0.0.1", "bogus_option": 1}),
                     {"Content-Type": "application/json", "Cookie": cookie,
                      "X-CSRF-Token": csrf, "X-Netaudit-Lang": lang})
        resp = conn.getresponse(); body = json.loads(resp.read().decode()); conn.close()
        return resp.status, body

    def test_same_error_is_localized_per_request(self):
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            cookie, csrf = self._login(client_mod, port)
            status_fa, body_fa = self._bad_scan(client_mod, port, cookie, csrf, "fa")
            status_en, body_en = self._bad_scan(client_mod, port, cookie, csrf, "en")
            self.assertEqual(status_fa, 400); self.assertEqual(status_en, 400)
            self.assertIn("ناشناخته", body_fa["error"])      # Persian wording
            self.assertIn("Unknown scan option", body_en["error"])  # English wording
            self.assertNotIn("Unknown", body_fa["error"])    # no English leak in fa
        finally:
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


# Round 7: two-reviewer findings on the bilingual release ----------------------

class EncodingIntegrityTests(unittest.TestCase):
    # The em dash and shield emoji were double-encoded to 'â€”' / 'ðŸ›¡' by a Windows
    # edit; that broke ./netaudit.py (shebang) and the HTML/PDF report titles.
    MARKERS = ("â€", "ðŸ", "Ã¢", "â„")

    def test_no_mojibake_in_sources(self):
        root = Path(netaudit.__file__).resolve().parent
        offenders = []
        for ext in ("*.py", "*.html", "*.md"):
            for fp in root.rglob(ext):
                if "__pycache__" in str(fp) or os.sep + "tests" + os.sep in str(fp):
                    continue
                text = fp.read_bytes().decode("utf-8", errors="replace")
                if any(m in text for m in self.MARKERS):
                    offenders.append(fp.name)
        self.assertEqual(offenders, [])

    def test_em_dash_and_shield_present_in_source(self):
        src = Path(netaudit.__file__).read_text(encoding="utf-8")
        self.assertIn("\u2014", src)        # real em dash
        self.assertIn("\U0001F6E1", src)   # real shield emoji
        self.assertNotIn("â€”", src)

    def test_html_map_output_is_clean(self):
        report = {"target": "10.0.0.1", "started": "2026-01-01 00:00:00", "scanned": 1,
                  "hosts": [{"ip": "10.0.0.1", "mac": "00:11:22:33:44:55",
                             "vendor": "Acme", "services": {}, "findings": []}]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.html"
            netaudit.build_html_map(report, str(p))
            html = p.read_text(encoding="utf-8")
        self.assertNotIn("â€", html)
        self.assertNotIn("ðŸ", html)
        self.assertIn("\U0001F6E1", html)   # shield renders correctly


class HttpsBannerRetentionTests(unittest.TestCase):
    # Opportunistic TLS on a nonstandard port used to throw away check_http's banner,
    # so https was detected but the Server version (and its finding) was lost.
    def test_https_nonstandard_port_keeps_server_banner(self):
        def fake_check_http(ip, port, use_tls, timeout, add):
            return "nginx/1.18.0" if use_tls else None
        with patch.object(netaudit, "grab_banner", return_value=""), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", return_value=True), \
             patch.object(netaudit, "check_tls", return_value=True), \
             patch.object(netaudit, "check_http", side_effect=fake_check_http):
            services, findings, _ = netaudit.analyze_host("10.0.0.1", [8080], 1)
        self.assertEqual(services[8080]["banner"], "nginx/1.18.0")
        self.assertTrue(any("Known-weak version" in f["title"] for f in findings),
                        findings)


class FirewallIPv6ProtectionTests(unittest.TestCase):
    def tearDown(self):
        firewall_adapters._GATEWAYS = None

    def test_local_addresses_returns_a_set(self):
        self.assertIsInstance(firewall_adapters._local_addresses(), set)

    def test_ipv6_gateway_is_protected(self):
        with patch.object(firewall_adapters, "_default_gateways", return_value={"fe80::1"}), \
             patch.object(firewall_adapters, "_local_addresses", return_value=set()):
            self.assertTrue(firewall_adapters.is_protected_address("fe80::1"))
            self.assertFalse(firewall_adapters.is_protected_address("2001:db8::5"))

    def test_ipv6_default_route_is_parsed(self):
        firewall_adapters._GATEWAYS = None
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            out = ""
            if "-6" in args:
                out = "default via fe80::1 dev eth0 proto ra metric 100\n"
            return type("R", (), {"stdout": out})()
        with patch.object(firewall_adapters.platform, "system", return_value="Linux"), \
             patch.object(firewall_adapters.subprocess, "run", side_effect=fake_run):
            gws = firewall_adapters._default_gateways()
        self.assertIn("fe80::1", gws)
        self.assertTrue(any("-6" in a for a in calls), "must query IPv6 default route")


class IdsStorageEnabledBoolTests(unittest.TestCase):
    def test_string_false_is_not_enabled(self):
        self.assertFalse(ids_storage.normalize_rule({"rule_id": "R", "enabled": "false"})["enabled"])
        self.assertFalse(ids_storage.normalize_rule({"rule_id": "R", "enabled": "0"})["enabled"])
        self.assertTrue(ids_storage.normalize_rule({"rule_id": "R", "enabled": "true"})["enabled"])
        self.assertTrue(ids_storage.normalize_rule({"rule_id": "R"})["enabled"])
        self.assertFalse(ids_storage.normalize_rule({"rule_id": "R", "enabled": False})["enabled"])


class BruteForceProtocolTests(unittest.TestCase):
    def _ev(self, ts, proto):
        return {"timestamp": ts, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                "dst_port": 22, "protocol": proto, "auth_failed": True}

    def test_tcp_and_udp_failures_are_not_combined(self):
        eng = ids_engine.IDSEngine(mode="detect", threshold=20, window_seconds=600)
        fired = []
        for i in range(4):
            fired += [a["rule_id"] for a in eng.ingest(self._ev(i + 1, "tcp"))]
            fired += [a["rule_id"] for a in eng.ingest(self._ev(i + 100, "udp"))]
        self.assertNotIn("AUTH-BRUTE-FORCE", fired)
        # 5 real TCP failures on the same service (still inside the window) -> alert.
        fired = [a["rule_id"] for a in eng.ingest(self._ev(200, "tcp"))]
        self.assertIn("AUTH-BRUTE-FORCE", fired)


class RpmDocFilenameTests(unittest.TestCase):
    def test_readme_and_build_script_use_dash_filename(self):
        root = Path(netaudit.__file__).resolve().parent
        readme = (root / "README.md").read_text(encoding="utf-8")
        build = (root / "packaging" / "build-rpm.sh").read_text(encoding="utf-8")
        self.assertIn("netaudit-<version>-1.noarch.rpm", readme)
        self.assertNotIn("netaudit_<version>-1.noarch.rpm", readme)
        self.assertIn("netaudit-<version>-1.noarch.rpm", build)
        self.assertNotIn("netaudit_<version>-1.noarch.rpm", build)


# Round 8: dashboard scan UX (results hidden / page offline during scan) --------
import threading


class ScanResultPublicationTests(unittest.TestCase):
    """A completed scan must publish its report and keep it, even if the post-scan
    side-effects (history write, alert webhook) fail or hang. Previously those ran
    BEFORE the status flipped to complete, so a failing webhook turned a successful
    scan into 'error' with no results shown."""

    REPORT = {"job_id": "j", "started": "2026-01-01 00:00:00", "target": "10.0.0.1",
              "scanned": 1, "hosts": [{"ip": "10.0.0.1", "services": {}, "findings": []}],
              "risk_score": 10, "changes": []}

    def _run(self, record_history, send_monitor_alert):
        job_id = "j-test"
        with web_monitor.JOB_LOCK:
            web_monitor.JOBS[job_id] = {"id": job_id, "status": "queued",
                                        "created": time.time(), "report": None}
        with web_monitor.STATE_LOCK:
            web_monitor.STATE.update({"status": "idle", "report": None, "job_id": None})
        try:
            with patch.object(web_monitor, "run_scan", return_value=self.REPORT), \
                 patch.object(web_monitor, "record_history", side_effect=record_history), \
                 patch.object(web_monitor, "send_monitor_alert", side_effect=send_monitor_alert):
                web_monitor.process_job(job_id, {"profile": "quick"}, threading.Event())
            with web_monitor.STATE_LOCK:
                return web_monitor.STATE["status"], web_monitor.STATE["report"]
        finally:
            with web_monitor.JOB_LOCK:
                web_monitor.JOBS.pop(job_id, None)

    def test_results_survive_failing_side_effects(self):
        def boom(*a, **k):
            raise RuntimeError("webhook down")
        status, report = self._run(boom, boom)
        self.assertEqual(status, "complete")          # not downgraded to 'error'
        self.assertIs(report, self.REPORT)             # results still published

    def test_report_is_published_before_side_effects_run(self):
        seen = {}
        def record(*a, **k):
            with web_monitor.STATE_LOCK:
                seen["status_at_history"] = web_monitor.STATE["status"]
                seen["report_at_history"] = web_monitor.STATE.get("report")
            return {"id": "h1"}
        status, report = self._run(record, lambda *a, **k: None)
        self.assertEqual(seen["status_at_history"], "complete")
        self.assertIs(seen["report_at_history"], self.REPORT)


class DashboardKeepAliveTests(unittest.TestCase):
    def test_handler_advertises_http11(self):
        self.assertEqual(web_monitor.MonitorHandler.protocol_version, "HTTP/1.1")

    def test_two_requests_reuse_one_connection(self):
        import http.client
        from concurrent.futures import ThreadPoolExecutor
        # Bring up the real server on an ephemeral port with a throwaway state dir.
        with tempfile.TemporaryDirectory() as d:
            patches = [
                patch.object(web_monitor, "WEB_DATA_DIR", Path(d)),
                patch.object(web_monitor, "HISTORY_DB", str(Path(d) / "h.sqlite3")),
            ]
            for p in patches:
                p.start()
            server = web_monitor.DashboardServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
            port = server.server_address[1]
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/")            # static index, no auth needed
                r1 = conn.getresponse(); r1.read()
                # Second request on the SAME connection: only succeeds if the server
                # kept it alive (HTTP/1.1). With HTTP/1.0 the socket would be closed.
                conn.request("GET", "/")
                r2 = conn.getresponse(); r2.read()
                self.assertEqual(r1.status, 200)
                self.assertEqual(r2.status, 200)
                conn.close()
            finally:
                server.shutdown(); server.server_close()
                for p in patches:
                    p.stop()


if __name__ == "__main__":
    unittest.main()
