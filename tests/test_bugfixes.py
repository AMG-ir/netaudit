"""Regression tests for the 19 review fixes.

Each test targets a specific bug that was found in review and confirms it is now
closed. Run with the rest of the suite via unittest.
"""

import json
import shutil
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
import agent_service
import ids_engine
import ids_storage
import ids_agent
import ids_signatures
import advanced_audit
import security_audit
import cve_database
import local_network_audit
import signature_audit
import netaudit
import web_monitor


class _FakeResult:
    def __init__(self, stdout):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = 0


# Bug 1 -------------------------------------------------------------------
class FirewallHandleMatchTests(unittest.TestCase):
    _MARKER = 'comment "NetAudit-IDS-Temporary"'

    def test_exact_address_not_substring(self):
        out = ("chain input {\n"
               f"  ip saddr 10.0.0.10 drop {self._MARKER} handle 7\n"
               f"  ip saddr 10.0.0.1 drop {self._MARKER} handle 9\n"
               "}\n")
        runner = lambda cmd, **kw: _FakeResult(out)
        # 10.0.0.1 must return its OWN handle (9), not 10.0.0.10's (7).
        self.assertEqual(firewall_adapters.find_rule_handle("10.0.0.1", runner=runner), "9")
        self.assertEqual(firewall_adapters.find_rule_handle("10.0.0.10", runner=runner), "7")

    def test_cidr_is_not_treated_as_exact_host(self):
        # Reviewer's reproduced case: looking up 10.0.0.128 must NOT match the
        # network rule 10.0.0.128/25 (a different rule).
        out = f"ip saddr 10.0.0.128/25 drop {self._MARKER} handle 3\n"
        runner = lambda cmd, **kw: _FakeResult(out)
        self.assertIsNone(firewall_adapters.find_rule_handle("10.0.0.128", runner=runner))
        self.assertIsNone(firewall_adapters.find_rule_handle("10.0.0.1", runner=runner))

    def test_admin_rule_without_comment_is_not_matched(self):
        # A hand-added operator rule on the same address must never be deleted.
        out = "ip saddr 10.0.0.1 drop handle 9\n"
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
        base = engine.base_threshold
        engine.apply_rules([{"rule_id": "NET-PORT-SWEEP", "enabled": True,
                             "threshold": 5, "allowlist": ["10.1.1.1"]}])
        # Sweep rule tunes ONLY the sweep detector; burst stays at base.
        self.assertEqual(engine.sweep_threshold, 5)
        self.assertEqual(engine.burst_threshold, base)
        self.assertIn("10.1.1.1", engine.allowlist)
        engine.apply_rules([])  # rule removed -> effects must revert
        self.assertEqual(engine.sweep_threshold, base)
        self.assertNotIn("10.1.1.1", engine.allowlist)

    def test_sweep_and_burst_thresholds_are_independent(self):
        engine = ids_engine.IDSEngine(mode="detect", threshold=20)
        engine.apply_rules([{"rule_id": "NET-CONNECTION-BURST", "enabled": True, "threshold": 3}])
        # Configuring burst must NOT lower sweep sensitivity (the old shared-threshold bug).
        self.assertEqual(engine.burst_threshold, 3)
        self.assertEqual(engine.sweep_threshold, 20)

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
        # the rule is tagged with a NetAudit comment so unblock only removes our own
        self.assertIn("comment", v4)
        self.assertIn("NetAudit-IDS-Temporary", v4)
        self.assertIn("comment", v6)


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
        for value in (True, "true", "1", "yes", "on", 1):
            self.assertTrue(ids_engine._as_bool(value), value)
        self.assertFalse(ids_engine._as_bool(False))
        self.assertFalse(ids_engine._as_bool(None))

    def test_unknown_string_raises(self):
        # bool("garbage") is True in Python; a strict parser must reject unknown
        # strings rather than silently counting them as a failure / enabling a rule.
        for value in ("garbage", "maybe", "2", "nope"):
            with self.assertRaises(ValueError, msg=value):
                ids_engine._as_bool(value)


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
        import io, re
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with patch.object(sys, "argv", argv):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stdout(buf):
                    netaudit.main()
        self.assertEqual(ctx.exception.code, 0)
        # Strip ANSI color codes so the assertions are terminal-independent: in a real
        # tty the section headings are colorized, which would otherwise break exact
        # substring checks like "Help & version:".
        return re.sub(r"\x1b\[[0-9;]*m", "", buf.getvalue())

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

    def test_unknown_enabled_string_raises(self):
        # bool("garbage") is True; an unrecognized enabled value must be rejected,
        # not silently stored as an enabled rule.
        with self.assertRaises(ValueError):
            ids_storage.normalize_rule({"rule_id": "R", "enabled": "garbage"})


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


class NoSilentBroadExceptTests(unittest.TestCase):
    def test_scanner_has_no_broad_silent_except(self):
        # A bare `except:` or `except Exception:` whose whole body is `pass` hides real
        # bugs. Best-effort probes must narrow to the expected exception types.
        import ast as _ast
        src = Path(netaudit.__file__).read_text(encoding="utf-8")
        tree = _ast.parse(src)
        offenders = []
        for node in _ast.walk(tree):
            if isinstance(node, _ast.ExceptHandler):
                silent = len(node.body) == 1 and isinstance(node.body[0], _ast.Pass)
                broad = node.type is None or (isinstance(node.type, _ast.Name)
                                              and node.type.id == "Exception")
                if silent and broad:
                    offenders.append(node.lineno)
        self.assertEqual(offenders, [], f"silent broad excepts at lines {offenders}")


# Round 9: scanner ACCURACY (OS fingerprint, TLS cert, service detection) -------

class OsFingerprintAccuracyTests(unittest.TestCase):
    def test_ttl_hop_normalization(self):
        # 64 unix, 128 windows, 255 network; hop loss rounds UP to the nearest boundary.
        self.assertEqual(netaudit.os_guess_from_ttl(64)[:3], (64, 0, "unix"))
        self.assertEqual(netaudit.os_guess_from_ttl(60)[:3], (64, 4, "unix"))
        self.assertEqual(netaudit.os_guess_from_ttl(65)[:3], (128, 63, "windows"))
        self.assertEqual(netaudit.os_guess_from_ttl(128)[:3], (128, 0, "windows"))
        self.assertEqual(netaudit.os_guess_from_ttl(129)[:3], (255, 126, "network"))
        self.assertEqual(netaudit.os_guess_from_ttl(252)[:3], (255, 3, "network"))
        self.assertIsNone(netaudit.os_guess_from_ttl(0))
        self.assertIsNone(netaudit.os_guess_from_ttl(256))

    def test_banner_hint_stronger_than_ttl(self):
        self.assertEqual(netaudit.os_hint_from_banners({22: {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu"}})[0], "Linux")
        self.assertEqual(netaudit.os_hint_from_banners({80: {"banner": "Microsoft-IIS/10.0"}})[0], "Windows")
        self.assertIsNone(netaudit.os_hint_from_banners({80: {"banner": "nginx/1.20.1"}}))
        self.assertIsNone(netaudit.os_hint_from_banners({}))

    def test_fingerprint_prefers_banner_and_keeps_ttl(self):
        ping = type("R", (), {"stdout": "64 bytes from 10.0.0.1: ttl=60 time=1 ms"})()
        with patch.object(netaudit, "ping_command", return_value=["ping", "10.0.0.1"]), \
             patch.object(netaudit.subprocess, "run", return_value=ping):
            g = netaudit.os_fingerprint_ttl("10.0.0.1", 1, services={80: {"banner": "nginx (Ubuntu)"}})
        self.assertEqual(g["guess"], "Linux")
        self.assertEqual(g["method"], "banner")
        self.assertIn("medium", g["confidence"])
        self.assertEqual(g["ttl"], 60)

    def test_fingerprint_ttl_only_is_low_confidence(self):
        ping = type("R", (), {"stdout": "ttl=128"})()
        with patch.object(netaudit, "ping_command", return_value=["ping", "10.0.0.1"]), \
             patch.object(netaudit.subprocess, "run", return_value=ping):
            g = netaudit.os_fingerprint_ttl("10.0.0.1", 1, services={})
        self.assertEqual(g["method"], "ttl")
        self.assertEqual(g["guess"], "Windows")
        self.assertIn("low", g["confidence"])

    def test_fingerprint_none_when_no_signal(self):
        with patch.object(netaudit, "ping_command", return_value=["ping", "10.0.0.1"]), \
             patch.object(netaudit.subprocess, "run", side_effect=OSError()):
            self.assertIsNone(netaudit.os_fingerprint_ttl("10.0.0.1", 1, services={}))


class TlsCertExpiryAccuracyTests(unittest.TestCase):
    def test_expired_reported_as_expired(self):
        sev, title, fix = netaudit.describe_cert_expiry(-12)
        self.assertEqual(sev, "HIGH")
        self.assertIn("EXPIRED 12", title)
        self.assertNotIn("-12", title)  # the old bug: "expires in -12 days"

    def test_expiring_soon_is_medium(self):
        sev, title, _ = netaudit.describe_cert_expiry(10)
        self.assertEqual(sev, "MEDIUM")
        self.assertIn("expires in 10 days", title)

    def test_healthy_cert_no_finding(self):
        self.assertIsNone(netaudit.describe_cert_expiry(90))
        self.assertIsNone(netaudit.describe_cert_expiry(30))


class ServiceDetectionAccuracyTests(unittest.TestCase):
    def test_memcached_requires_anchored_version(self):
        self.assertEqual(netaudit.classify_service(11211, "VERSION 1.6.22\r\n")["service"], "memcached")
        # a banner that merely contains 'version' must NOT be memcached
        self.assertNotEqual(
            netaudit.classify_service(902, "220 VMware Authentication Daemon Version 1.10")["service"],
            "memcached")

    def test_vnc_signature(self):
        self.assertEqual(netaudit.classify_service(5900, "RFB 003.008\n")["service"], "vnc")


# Round 10: scanner POWER / EXTENSIBILITY (probe registry, version + checks) -----

class ServiceProbeRegistryTests(unittest.TestCase):
    def test_registry_is_the_single_extension_point(self):
        for port in (6379, 11211, 9200, 3389, 1883, 5432, 5672):
            self.assertIn(port, netaudit.SERVICE_PROBES)

    def test_matchers_are_pure(self):
        self.assertTrue(netaudit.SERVICE_PROBES[6379][1](b"+PONG\r\n"))
        self.assertFalse(netaudit.SERVICE_PROBES[6379][1](b"-ERR bad\r\n"))
        self.assertTrue(netaudit.SERVICE_PROBES[3389][1](b"\x03\x00\x00\x0b\xd0"))
        self.assertFalse(netaudit.SERVICE_PROBES[3389][1](b"HTTP/1.1 200"))

    def test_probe_returns_raw_first_line_for_text_protocols(self):
        with patch.object(netaudit, "grab_raw_banner", return_value=b"+PONG\r\n"):
            self.assertEqual(netaudit.probe_service_signature("10.0.0.1", 6379, 1), "+PONG")

    def test_probe_returns_fixed_evidence_for_binary_protocols(self):
        with patch.object(netaudit, "grab_raw_banner", return_value=b"\x03\x00\x00\x0b\xd0"):
            self.assertEqual(netaudit.probe_service_signature("10.0.0.1", 3389, 1),
                             "RDP X.224 negotiation response")
        with patch.object(netaudit, "grab_raw_banner", return_value=b"S"):
            self.assertIn("PostgreSQL SSL negotiation", netaudit.probe_service_signature("10.0.0.1", 5432, 1))

    def test_probe_non_matching_response_is_empty(self):
        with patch.object(netaudit, "grab_raw_banner", return_value=b"HTTP/1.1 400"):
            self.assertEqual(netaudit.probe_service_signature("10.0.0.1", 6379, 1), "")

    def test_probe_unknown_port_is_empty(self):
        with patch.object(netaudit, "grab_raw_banner", return_value=b"anything"):
            self.assertEqual(netaudit.probe_service_signature("10.0.0.1", 9999, 1), "")

    def test_probe_mysql_handshake(self):
        raw = b"\x0a\x00\x00\x00\x0a8.0.32\x00rest"
        with patch.object(netaudit, "grab_raw_banner", return_value=raw):
            out = netaudit.probe_service_signature("10.0.0.1", 3306, 1)
        self.assertIn("MySQL handshake", out)
        self.assertIn("8.0.32", out)


class VersionExtractionPowerTests(unittest.TestCase):
    def test_expanded_products(self):
        self.assertEqual(netaudit.service_metadata("x", "HIGH", "Server: Apache-Coyote/1.1", "m")["product"], "Tomcat")
        self.assertEqual(netaudit.service_metadata("x", "HIGH", "SSH-2.0-dropbear_2022.83", "m")["product"], "Dropbear")
        self.assertEqual(netaudit.service_metadata("x", "HIGH", "PostgreSQL 14.2 on x86_64", "m")["product"], "PostgreSQL")
        self.assertEqual(netaudit.service_metadata("x", "HIGH", "nginx/1.25.3", "m")["version"], "1.25.3")
        self.assertEqual(netaudit.service_metadata("x", "HIGH", "lighttpd/1.4.71", "m")["product"], "lighttpd")


class ClassifyExtraServicesTests(unittest.TestCase):
    def test_sip_tomcat_haproxy(self):
        self.assertEqual(netaudit.classify_service(5060, "SIP/2.0 200 OK")["service"], "sip")
        self.assertEqual(netaudit.classify_service(8080, "Apache-Coyote/1.1")["service"], "tomcat")
        self.assertEqual(netaudit.classify_service(8404, "Server: haproxy")["service"], "haproxy")


class HttpCookieFlagTests(unittest.TestCase):
    def test_missing_httponly_flagged_over_plain_http(self):
        import http.server
        findings = []
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Set-Cookie", "session=abc123; Path=/")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            def log_message(self, *a):
                return
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            netaudit.check_http("127.0.0.1", port, False, 3, lambda *a, **k: findings.append(a))
        finally:
            srv.shutdown()
            srv.server_close()
        titles = " ".join(str(f[2]) for f in findings)
        self.assertIn("HttpOnly", titles)
        # Secure is only required over TLS; tls=False here so it must not appear.
        self.assertNotIn("Secure flag", titles)


# Round 11: Service & Vulnerability Detection (module B) ------------------------

class TlsServiceNamingTests(unittest.TestCase):
    def test_secure_port_named_not_generic_tls(self):
        # A TLS handshake on a known secure port must name the protocol, not 'tls'.
        self.assertEqual(netaudit.classify_service(636, "", tls_detected=True)["service"], "ldaps")
        self.assertEqual(netaudit.classify_service(465, "", tls_detected=True)["service"], "smtps")
        self.assertEqual(netaudit.classify_service(993, "", tls_detected=True)["service"], "imaps")
        # An unknown TLS port still falls back to generic 'tls'.
        self.assertEqual(netaudit.classify_service(49152, "", tls_detected=True)["service"], "tls")


class ServiceBasedRiskTests(unittest.TestCase):
    def test_redis_on_nonstandard_port_flagged(self):
        with patch.object(netaudit, "grab_banner", return_value="+PONG\r\n"), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", return_value=False):
            services, findings, _ = netaudit.analyze_host("10.0.0.1", [6380], 1)
        self.assertEqual(services[6380]["service"], "redis")
        self.assertIn("Redis reachable from the network", [f["title"] for f in findings])

    def test_standard_port_not_double_flagged(self):
        # 6379 is already in RISKY; the service-based pass must not add a second finding.
        with patch.object(netaudit, "grab_banner", return_value="+PONG\r\n"), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", return_value=False), \
             patch.object(netaudit, "check_redis", side_effect=lambda *a, **k: None):
            _, findings, _ = netaudit.analyze_host("10.0.0.1", [6379], 1)
        titles = [f["title"] for f in findings]
        self.assertEqual(titles.count("Redis reachable from network"), 1)
        self.assertNotIn("Redis reachable from the network", titles)  # service-based skipped


class VersionFlagRobustnessTests(unittest.TestCase):
    def test_vsftpd_multidigit_and_only_234_flagged(self):
        hit = []
        netaudit.check_version_flags("220 (vsFTPd 2.3.4)", lambda *a, **k: hit.append(a), 21)
        self.assertTrue(any("vsFTPd 2.3.4" in str(f) for f in hit))
        miss = []
        netaudit.check_version_flags("220 (vsFTPd 3.0.5)", lambda *a, **k: miss.append(a), 21)
        self.assertEqual(miss, [])  # 3.0.5 is not the backdoored release


# Round 12: Security Audit risk scoring (module C) -----------------------------

class RiskScoringTests(unittest.TestCase):
    def _score(self, sev, conf="HIGH", category=None):
        f = {"severity": sev, "confidence": conf}
        if category:
            f["category"] = category
        return security_audit.compute_risk([f])["score"]

    def test_severity_ordering(self):
        self.assertGreater(self._score("CRITICAL"), self._score("HIGH"))
        self.assertGreater(self._score("HIGH"), self._score("MEDIUM"))
        self.assertGreater(self._score("MEDIUM"), self._score("LOW"))
        self.assertGreater(self._score("LOW"), self._score("INFO"))

    def test_confidence_modulates(self):
        self.assertGreater(security_audit.compute_risk(
            [{"severity": "HIGH", "confidence": "HIGH"}])["score"],
            security_audit.compute_risk([{"severity": "HIGH", "confidence": "LOW"}])["score"])

    def test_category_emphasis(self):
        self.assertGreater(self._score("HIGH", "HIGH", "backdoor-indicator"),
                           self._score("HIGH", "HIGH", "anomaly"))

    def test_saturates_not_a_count(self):
        # 40 low-confidence port hits must NOT approach 100 (that was the count model).
        many = security_audit.compute_risk(
            [{"severity": "LOW", "confidence": "LOW"} for _ in range(40)])
        self.assertLess(many["score"], 80)
        # a single high-confidence critical lands in the HIGH band on its own
        crit = security_audit.compute_risk([{"severity": "CRITICAL", "confidence": "HIGH"}])
        self.assertGreaterEqual(crit["score"], 55)
        self.assertIn(crit["level"], ("HIGH", "CRITICAL"))

    def test_empty_is_none(self):
        r = security_audit.compute_risk([])
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "NONE")

    def test_breakdown_sorted_and_counted(self):
        r = security_audit.compute_risk([
            {"severity": "LOW", "confidence": "LOW", "title": "small"},
            {"severity": "CRITICAL", "confidence": "HIGH", "title": "big"},
        ])
        self.assertEqual(r["top_contributors"][0]["title"], "big")
        self.assertEqual(r["finding_count"], 2)

    def test_audit_report_attaches_risk(self):
        report = {"hosts": [{"ip": "1.1.1.1",
                             "services": {4444: {"service": "unknown"}}, "findings": []}]}
        security_audit.audit_report(report)
        self.assertIn("risk", report["security_audit"])
        self.assertGreaterEqual(report["security_audit"]["risk"]["score"], 0)


# Round 13: Endpoint Audit service-drift + persistence (module D) ---------------

class ServiceDriftTests(unittest.TestCase):
    def test_normalize_windows_pairs_name_and_state(self):
        snap = {"platform": "windows", "services": [
            "SERVICE_NAME: Foo",
            "        STATE              : 4  RUNNING",
            "SERVICE_NAME: Bar",
            "        STATE              : 1  STOPPED",
        ]}
        self.assertEqual(endpoint_audit.normalize_services(snap),
                         [{"name": "Foo", "state": "RUNNING"},
                          {"name": "Bar", "state": "STOPPED"}])

    def test_normalize_linux_handles_bullet_prefix(self):
        snap = {"platform": "linux", "services": [
            "UNIT LOAD ACTIVE SUB DESCRIPTION",
            "● evil.service loaded failed failed /tmp/evil",
            "ssh.service loaded active running OpenBSD Secure Shell server",
        ]}
        got = {s["name"]: s["state"] for s in endpoint_audit.normalize_services(snap)}
        self.assertEqual(got.get("evil.service"), "FAILED")
        self.assertEqual(got.get("ssh.service"), "ACTIVE")

    def test_diff_detects_new_removed_changed(self):
        base = [{"name": "ssh.service", "state": "ACTIVE"},
                {"name": "old.service", "state": "ACTIVE"}]
        cur = [{"name": "ssh.service", "state": "INACTIVE"},
               {"name": "new.service", "state": "ACTIVE"}]
        titles = {f["title"] for f in endpoint_audit.diff_services(cur, base)}
        self.assertIn("New system service appeared", titles)
        self.assertIn("Baseline system service disappeared", titles)
        self.assertIn("System service state changed", titles)

    def test_diff_is_factual_high_confidence_service_change(self):
        cur = [{"name": "new.service", "state": "ACTIVE"}]
        findings = endpoint_audit.diff_services(cur, [])
        self.assertTrue(all(f["confidence"] == "HIGH" and f["category"] == "service-change"
                            for f in findings))

    def test_diff_no_change_is_empty(self):
        same = [{"name": "a", "state": "ACTIVE"}]
        self.assertEqual(endpoint_audit.diff_services(same, same), [])

    def test_startup_in_temp_flagged_but_normal_path_not(self):
        flagged = endpoint_audit.analyze_snapshot({
            "listeners": [], "collection_warnings": [],
            "startup": [{"type": "init.d", "target": "/tmp/mal"}]})
        self.assertTrue(any("user-writable/temp location" in f["title"] for f in flagged))
        clean = endpoint_audit.analyze_snapshot({
            "listeners": [], "collection_warnings": [],
            "startup": [{"type": "systemd-enabled", "target": "ssh.service"}]})
        self.assertEqual(clean, [])

    def test_audit_local_endpoint_uses_service_baseline(self):
        snap = {"platform": "linux", "listeners": [], "collection_warnings": [],
                "startup": [], "processes": [],
                "services": ["ssh.service loaded active running x",
                             "db.service loaded active running y"]}
        with patch.object(endpoint_audit, "collect_snapshot", return_value=snap):
            res = endpoint_audit.audit_local_endpoint(
                baseline_services=[{"name": "ssh.service", "state": "ACTIVE"}])
        self.assertIn("New system service appeared",
                      {f["title"] for f in res["findings"]})


# Round 14: Advanced Audit -> Host Integrity Monitoring (module E) --------------

class HostIntegrityTests(unittest.TestCase):
    def test_baseline_normalizes_identities(self):
        b = advanced_audit.build_integrity_baseline(
            files=[{"path": "/etc/passwd", "sha256": "aa"}, {"path": "/etc/hosts", "sha256": "bb"}],
            services=[{"service": "ssh"}, {"service": "redis"}],
            listeners=[{"address": "*", "port": 6379, "pid": 10}],
            tasks=["BackupTask"], processes=["1 root sshd"])
        self.assertEqual(b["files"], {"/etc/passwd": "aa", "/etc/hosts": "bb"})
        self.assertIn("ssh", b["services"])
        self.assertEqual(b["listeners"], ["*:6379"])       # PID dropped
        self.assertEqual(b["processes"], ["root sshd"])    # PID collapsed

    def test_verify_clean_when_only_pid_changes(self):
        base = advanced_audit.build_integrity_baseline(
            files=[{"path": "/a", "sha256": "x"}], services=[{"service": "ssh"}],
            listeners=[{"address": "*", "port": 22, "pid": 1}], tasks=["T"], processes=["1 root sshd"])
        v = advanced_audit.verify_integrity(
            base, files=[{"path": "/a", "sha256": "x"}], services=[{"service": "ssh"}],
            listeners=[{"address": "*", "port": 22, "pid": 999}], tasks=["T"], processes=["2 root sshd"])
        self.assertEqual(v["status"], "clean")
        self.assertEqual(v["findings"], [])
        self.assertEqual(v["risk_score"], 0)

    def test_verify_detects_all_change_kinds(self):
        base = advanced_audit.build_integrity_baseline(
            files=[{"path": "/a", "sha256": "x"}], services=[{"service": "ssh"}],
            listeners=[{"address": "*", "port": 22}], tasks=[], processes=[])
        v = advanced_audit.verify_integrity(
            base, files=[{"path": "/a", "sha256": "CHANGED"}, {"path": "/new", "sha256": "n"}],
            services=[{"service": "ssh"}, {"service": "evil"}],
            listeners=[{"address": "*", "port": 22}, {"address": "*", "port": 4444}],
            tasks=["NewTask"], processes=[])
        self.assertEqual(v["status"], "changed")
        self.assertEqual(v["files"]["changed"], ["/a"])
        self.assertEqual(v["files"]["added"], ["/new"])
        self.assertIn("evil", v["services"]["added"])
        self.assertIn("*:4444", v["listeners"]["added"])
        self.assertIn("NewTask", v["tasks"]["added"])
        self.assertGreater(v["risk_score"], 0)
        self.assertTrue(all(f["category"] == "integrity" for f in v["findings"]))

    def test_new_service_riskier_than_process_churn(self):
        base = advanced_audit.build_integrity_baseline(services=[], processes=[])
        svc = advanced_audit.verify_integrity(base, services=[{"service": "evil"}])["risk_score"]
        proc = advanced_audit.verify_integrity(base, processes=["1 u x"])["risk_score"]
        self.assertGreater(svc, proc)

    def test_two_high_findings_saturate_to_high(self):
        # one file_changed alone is MEDIUM; adding a service_added (both HIGH/HIGH,
        # integrity category factor 1.15) must push the noisy-OR score past 55.
        base = advanced_audit.build_integrity_baseline(files=[{"path": "/a", "sha256": "x"}],
                                                       services=[{"service": "ssh"}])
        verdict = advanced_audit.verify_integrity(
            base, files=[{"path": "/a", "sha256": "changed"}],
            services=[{"service": "ssh"}, {"service": "evil"}])
        self.assertEqual(verdict["status"], "changed")
        self.assertEqual(verdict["risk_level"], "HIGH")
        self.assertGreaterEqual(verdict["risk_score"], 55)

    def test_build_agent_report_attaches_integrity(self):
        base = advanced_audit.build_integrity_baseline(files=[{"path": "/a", "sha256": "x"}])
        r = advanced_audit.build_agent_report(
            endpoint={"listeners": []}, files=[{"path": "/a", "sha256": "y"}],
            integrity_baseline=base)
        self.assertIn("host_integrity", r)
        self.assertEqual(r["host_integrity"]["files"]["changed"], ["/a"])


# Round 15: Endpoint Agent (module F) ----------------------------------------
class IdentityCountTests(unittest.TestCase):
    def test_equal_counts_are_stable(self):
        same = ["  1 root sshd", "  2 root cron"]
        self.assertEqual(advanced_audit.compare_identity_counts(
            same, ["  99 root sshd", "  88 root cron"], advanced_audit.process_identity), {})

    def test_second_instance_of_same_program_is_detected(self):
        before = ["  1 alice nc"]
        after = ["  1 alice nc", "  2 alice nc"]
        diff = advanced_audit.compare_identity_counts(before, after, advanced_audit.process_identity)
        self.assertEqual(diff["changed_count"], [{"identity": "alice nc", "from": 1, "to": 2}])
        # an identity that only exists on one side stays a plain add/remove
        diff2 = advanced_audit.compare_identity_counts([], after, advanced_audit.process_identity)
        self.assertEqual(diff2["added"], ["alice nc"])
        self.assertNotIn("changed_count", diff2)


class AgentProcessDuplicateTests(unittest.TestCase):
    HEADER = "    PID USER     COMMAND"

    def snapshot(self, processes):
        return {"endpoint": {"snapshot": {"listeners": [], "processes": list(processes),
                                          "services": [], "startup": [], "scheduled_tasks": [],
                                          "process_arguments": "not-collected"},
                             "findings": []}, "files": []}

    def test_duplicate_process_is_review_not_suspicious(self):
        # A duplicate process COUNT is low-signal churn (common on a live OS): it is still
        # DETECTED and recorded, but no longer escalates the whole cycle to "Suspicious".
        before = agent_service.analyze_change(self.snapshot([self.HEADER, "  1 alice nc"]),
                                              self.snapshot([self.HEADER, "  1 alice nc"]))
        self.assertEqual(before["status"], "Stable")
        after = agent_service.analyze_change(
            self.snapshot([self.HEADER, "  1 alice nc"]),
            self.snapshot([self.HEADER, "  1 alice nc", "  2 alice nc"]))
        self.assertEqual(after["status"], "Review")
        self.assertEqual(after["endpoint_changes"]["processes"]["changed_count"],
                         [{"identity": "alice nc", "from": 1, "to": 2}])

    def test_new_listener_still_suspicious(self):
        # A newly LISTENING port is high-signal (new exposure) -> Suspicious, not Review.
        before = self.snapshot([self.HEADER, "  1 alice init"])
        after = {"endpoint": {"snapshot": {"platform": "linux",
                                          "listeners": [{"address": "0.0.0.0", "port": 4444, "pid": 9}],
                                          "processes": ["  1 alice init"], "services": [],
                                          "startup": [], "scheduled_tasks": [],
                                          "process_arguments": "not-collected"},
                              "findings": []}, "files": []}
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Suspicious")


class AgentServiceDriftTests(unittest.TestCase):
    def snap(self, services):
        return {"endpoint": {"snapshot": {"platform": "linux", "listeners": [], "processes": [],
                                          "services": list(services), "startup": [],
                                          "scheduled_tasks": [], "process_arguments": "not-collected"},
                             "findings": []}, "files": []}

    def test_state_change_is_one_precise_finding_not_a_blob(self):
        before = self.snap(["● ssh.service loaded active OpenBSD Secure Shell server"])
        after = self.snap(["● ssh.service loaded inactive OpenBSD Secure Shell server"])
        changes = agent_service.analyze_change(before, after)["endpoint_changes"]
        self.assertEqual(len(changes["services"]), 1)
        finding = changes["services"][0]["title"]
        self.assertIn("state changed", finding)
        self.assertIn("ssh.service", changes["services"][0]["evidence"])

    def test_reordered_service_listing_is_not_a_change(self):
        a = self.snap(["● ssh.service loaded active x", "● cron.service loaded active y"])
        b = self.snap(["● cron.service loaded active y", "● ssh.service loaded active x"])
        self.assertEqual(agent_service.analyze_change(a, b)["status"], "Stable")

    def test_new_service_is_flagged_medium(self):
        a = self.snap(["● ssh.service loaded active x"])
        b = self.snap(["● ssh.service loaded active x", "● evil.service loaded active y"])
        changes = agent_service.analyze_change(a, b)["endpoint_changes"]
        titles = [(f["severity"], f["title"]) for f in changes["services"]]
        self.assertIn(("MEDIUM", "New system service appeared"), titles)


class AgentIntegrityWiringTests(unittest.TestCase):
    def make_snapshot(self, file_hash):
        def _snapshot(paths=None, include_process_args=False):
            return {"created": "now", "files": [{"path": "/etc/passwd", "sha256": file_hash}],
                    "endpoint": {"snapshot": {"platform": "linux", "listeners": [],
                                              "processes": ["  1 root init"],
                                              "services": ["● ssh.service loaded active x"],
                                              "startup": [], "scheduled_tasks": [],
                                              "process_arguments": "not-collected"},
                                 "findings": []}}
        return _snapshot

    def test_first_cycle_initial_then_verified_risk(self):
        agent_service = __import__("agent_service")
        directory = tempfile.mkdtemp()
        path = Path(directory) / "baseline.json"
        try:
            with patch.object(agent_service, "snapshot", self.make_snapshot("aaa")):
                first = agent_service.run_once(str(path))
                self.assertEqual(first["integrity"]["status"], "initial")
                with patch.object(agent_service, "snapshot", self.make_snapshot("bbb")):
                    second = agent_service.run_once(str(path))
            self.assertEqual(second["integrity"]["status"], "changed")
            # One confirmed file change is a MEDIUM fact (46/100), not proof of
            # compromise; two or more HIGH/HIGH integrity deltas saturate to HIGH.
            self.assertEqual(second["integrity"]["risk"]["level"], "MEDIUM")
            self.assertGreaterEqual(second["integrity"]["risk"]["score"], 40)
            self.assertIn("integrity_risk", second["comparison"])
            self.assertEqual(second["comparison"]["status"], "Suspicious")  # via file_changes
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["schema"], 2)
            self.assertIn("integrity", stored)
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    def test_identical_cycles_keep_integrity_clean(self):
        agent_service = __import__("agent_service")
        directory = tempfile.mkdtemp()
        path = Path(directory) / "baseline.json"
        try:
            with patch.object(agent_service, "snapshot", self.make_snapshot("aaa")):
                agent_service.run_once(str(path))
                second = agent_service.run_once(str(path))
            self.assertEqual(second["integrity"]["status"], "clean")
            self.assertNotIn("integrity_risk", second["comparison"])
        finally:
            shutil.rmtree(directory, ignore_errors=True)


class IdsAccuracyTests(unittest.TestCase):
    """Module G: IDS detection accuracy improvements (entropy DNS, robust beacon,
    per-destination burst, accumulated brute-force, horizontal-scan, rule registry)."""

    def test_high_entropy_short_label_fires_dns(self):
        # A base32-style encoded subdomain is the real tunneling signature; the old
        # length-only rule missed anything under 180 chars.
        engine = ids_engine.IDSEngine(mode="detect")
        encoded = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0.exfil.example"  # 41-char first label
        out = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.8", "dst_ip": "1.1.1.1",
                             "dst_port": 53, "protocol": "udp", "metadata": encoded})
        dns = [a for a in out if a["rule_id"] == "DNS-TUNNEL-INDICATOR"]
        self.assertTrue(dns)
        self.assertEqual(dns[0]["confidence"], "LOW")
        self.assertEqual(dns[0]["evidence"]["trigger"], "encoded-label")

    def test_normal_dns_answer_does_not_fire(self):
        # A short, low-entropy, multi-label answer is ordinary DNS, not tunneling.
        engine = ids_engine.IDSEngine(mode="detect")
        out = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.8", "dst_ip": "1.1.1.1",
                             "dst_port": 53, "protocol": "udp",
                             "metadata": "www.example.com is an alias for cdn.example.net"})
        self.assertNotIn("DNS-TUNNEL-INDICATOR", [a["rule_id"] for a in out])

    def test_legacy_long_payload_still_fires(self):
        # Back-compat: a >=180 byte payload still triggers (length fallback).
        engine = ids_engine.IDSEngine(mode="detect")
        out = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.8", "dst_ip": "1.1.1.1",
                             "dst_port": 53, "protocol": "udp", "metadata": "x" * 200})
        self.assertIn("DNS-TUNNEL-INDICATOR", [a["rule_id"] for a in out])

    def test_beacon_survives_one_outlier_gap(self):
        # Regular cadence with a single large gap: median/MAD is robust, still a beacon.
        engine = ids_engine.IDSEngine(mode="detect", cooldown_seconds=1)
        fired = []
        for t in (1, 8, 15, 22, 29, 60, 43, 50):  # one 60s interloper
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": t, "src_ip": "10.0.0.7", "dst_ip": "10.0.0.9",
                 "dst_port": 443, "protocol": "tcp"})]
        self.assertIn("NET-BEACONING", fired)

    def test_irregular_traffic_is_not_a_beacon(self):
        # Wildly varying intervals must NOT be flagged as periodic.
        engine = ids_engine.IDSEngine(mode="detect", cooldown_seconds=1)
        fired = []
        for t in (1, 2, 9, 10, 40, 41, 42, 90):
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": t, "src_ip": "10.0.0.7", "dst_ip": "10.0.0.9",
                 "dst_port": 443, "protocol": "tcp"})]
        self.assertNotIn("NET-BEACONING", fired)

    def test_brute_force_fires_after_success_following_failures(self):
        # Five failures then a non-failure: the accumulated burst is still reported.
        engine = ids_engine.IDSEngine(mode="detect")
        fired = []
        for i in range(5):
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": i + 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                 "dst_port": 22, "protocol": "tcp", "auth_failed": True})]
        # sixth event is a normal (success) connection to the same service
        fired += [a["rule_id"] for a in engine.ingest(
            {"timestamp": 6, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
             "dst_port": 22, "protocol": "tcp", "auth_failed": False})]
        self.assertIn("AUTH-BRUTE-FORCE", fired)

    def test_horizontal_scan_detected(self):
        # One source hitting many distinct hosts on the same port.
        engine = ids_engine.IDSEngine(mode="detect")
        fired = []
        for i in range(ids_engine.HORIZONTAL_SCAN_MIN_DESTINATIONS):
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": i + 1, "src_ip": "10.0.0.50", "dst_ip": f"10.9.9.{i+1}",
                 "dst_port": 445, "protocol": "tcp"})]
        self.assertIn("NET-HORIZONTAL-SCAN", fired)

    def test_few_destinations_is_not_horizontal_scan(self):
        engine = ids_engine.IDSEngine(mode="detect")
        fired = []
        for i in range(3):
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": i + 1, "src_ip": "10.0.0.50", "dst_ip": f"10.9.9.{i+1}",
                 "dst_port": 445, "protocol": "tcp"})]
        self.assertNotIn("NET-HORIZONTAL-SCAN", fired)

    def test_detector_registry_can_disable_new_rule(self):
        # Registry integration: disabling a rule by id suppresses it, including the new one.
        engine = ids_engine.IDSEngine(mode="detect")
        engine.apply_rules([{"rule_id": "NET-HORIZONTAL-SCAN", "enabled": False}])
        fired = []
        for i in range(ids_engine.HORIZONTAL_SCAN_MIN_DESTINATIONS):
            fired += [a["rule_id"] for a in engine.ingest(
                {"timestamp": i + 1, "src_ip": "10.0.0.60", "dst_ip": f"10.8.8.{i+1}",
                 "dst_port": 445, "protocol": "tcp"})]
        self.assertNotIn("NET-HORIZONTAL-SCAN", fired)


class CaptureAccuracyTests(unittest.TestCase):
    """packet_capture.build_event is pure/scapy-free so extraction logic is testable."""

    def _base(self, **kw):
        args = dict(src_ip="10.0.0.5", dst_ip="10.0.0.9", src_port=51000,
                    dst_port=22, protocol="tcp", timestamp=1000.0)
        args.update(kw)
        return args

    def test_server_side_banner_gets_metadata(self):
        # SSH server -> client: sport=22, dport ephemeral. Old code keyed on dport
        # only and dropped this, so the SSH rule could never fire on live capture.
        ev = packet_capture.build_event(**self._base(src_port=22, dst_port=51000,
                                                     raw=b"SSH-2.0-OpenSSH_8.9"))
        self.assertEqual(ev["metadata"], "SSH-2.0-OpenSSH_8.9")

    def test_client_side_request_gets_metadata(self):
        ev = packet_capture.build_event(**self._base(src_port=51000, dst_port=80,
                                                     raw=b"GET /admin HTTP/1.1"))
        self.assertIn("GET /admin", ev["metadata"])

    def test_non_rule_port_has_no_metadata(self):
        ev = packet_capture.build_event(**self._base(src_port=51000, dst_port=9999,
                                                     raw=b"secret"))
        self.assertNotIn("metadata", ev)

    def test_metadata_is_capped(self):
        big = b"A" * (packet_capture.METADATA_MAX_BYTES + 100)
        ev = packet_capture.build_event(**self._base(dst_port=80, raw=big))
        self.assertEqual(len(ev["metadata"]), packet_capture.METADATA_MAX_BYTES)

    def test_invalid_utf8_does_not_crash(self):
        ev = packet_capture.build_event(**self._base(dst_port=80, raw=b"\xff\xfe bad"))
        self.assertIsInstance(ev["metadata"], str)

    def test_ipv6_zone_stripped(self):
        ev = packet_capture.build_event(src_ip="fe80::1%eth0", dst_ip="fe80::2%eth0",
                                        src_port=51000, dst_port=80, protocol="tcp",
                                        timestamp=1.0)
        self.assertEqual(ev["src_ip"], "fe80::1")
        self.assertEqual(ev["dst_ip"], "fe80::2")

    def test_flags_and_length_carried(self):
        ev = packet_capture.build_event(**self._base(flags="S", length=54))
        self.assertEqual(ev["flags"], "S")
        self.assertEqual(ev["length"], 54)

    def test_no_flags_for_udp(self):
        ev = packet_capture.build_event(**self._base(protocol="udp", flags=None))
        self.assertNotIn("flags", ev)

    def test_capture_events_default_bpf_unchanged(self):
        params = inspect.signature(packet_capture.capture_events).parameters
        self.assertEqual(params["bpf"].default, "ip")


class SignatureCatalogTests(unittest.TestCase):
    """Signatures are data (catalog) + a generic matcher, decoupled from the engine."""

    def test_existing_behaviors_preserved(self):
        self.assertEqual(ids_signatures.inspect_metadata({"dst_port": 443, "metadata": "cmd=whoami"}), [])
        self.assertIn("HTTP-SUSPICIOUS-PATTERN",
                      [h["rule_id"] for h in ids_signatures.inspect_metadata({"dst_port": 80, "metadata": "cmd=whoami"})])
        self.assertIn("SSH-LEGACY-PROTOCOL",
                      [h["rule_id"] for h in ids_signatures.inspect_metadata({"dst_port": 51000, "src_port": 22, "metadata": "SSH-1.99-OpenSSH"})])
        self.assertEqual([h["rule_id"] for h in ids_signatures.inspect_metadata({"dst_port": 53, "metadata": "x" * 200})], ["DNS-LONG-QUERY"])

    def test_direction_dst_does_not_match_source_port(self):
        # HTTP rule is dst-only: an ephemeral source port 80 must NOT trigger it.
        self.assertEqual(ids_signatures.inspect_metadata(
            {"dst_port": 51234, "src_port": 80, "metadata": "cmd=whoami"}), [])

    def test_telnet_cleartext_signature(self):
        hits = ids_signatures.inspect_metadata({"dst_port": 23, "metadata": "login: admin"})
        self.assertIn("TELNET-CLEARTEXT-AUTH", [h["rule_id"] for h in hits])

    def test_ftp_anon_signature(self):
        hits = ids_signatures.inspect_metadata({"dst_port": 51999, "src_port": 21, "metadata": "230 Login successful."})
        self.assertIn("FTP-ANON-ACCESS", [h["rule_id"] for h in hits])

    def test_register_signature_adds_without_touching_logic(self):
        original = list(ids_signatures.SIGNATURES)
        try:
            ids_signatures.register_signature({
                "rule_id": "TEST-MAGIC", "ports": (9999,), "direction": "dst",
                "pattern": r"magic-token", "severity": "LOW",
                "title": "Test", "confidence": "LOW",
            })
            self.assertIn("TEST-MAGIC",
                          [h["rule_id"] for h in ids_signatures.inspect_metadata({"dst_port": 9999, "metadata": "magic-token"})])
        finally:
            ids_signatures.SIGNATURES[:] = original  # restore catalog

    def test_register_signature_rejects_malformed(self):
        with self.assertRaises(ValueError):
            ids_signatures.register_signature({"rule_id": "BAD", "ports": (1,), "direction": "sideways", "pattern": "x", "severity": "LOW", "title": "t", "confidence": "LOW"})
        with self.assertRaises(ValueError):
            ids_signatures.register_signature({"rule_id": "BAD2"})  # missing fields

    def test_rules_are_data_not_hardcoded_branches(self):
        # Every catalog entry carries its own id/ports/severity/confidence.
        for rule in ids_signatures.SIGNATURES:
            for field in ("rule_id", "ports", "direction", "severity", "title", "confidence"):
                self.assertIn(field, rule)


class FirewallEnforcerSafetyTests(unittest.TestCase):
    """Controlled shutdown must not leave firewall blocks behind (most sensitive module)."""

    class _FakeNft:
        def __init__(self):
            self.blocked = {}   # address -> handle

        def __call__(self, command, **kwargs):
            class R:
                returncode = 0
                stdout = ""
                stderr = ""
            r = R()
            addr = command[command.index("saddr") + 1] if "saddr" in command else None
            if command[:2] == ["nft", "insert"]:
                self.blocked[addr] = str(len(self.blocked) + 1)
                r.stdout = ""
            elif command[:3] == ["nft", "-a", "list"]:
                h = self.blocked.get(command[command.index("saddr") + 1] if "saddr" in command else addr)
                # list output must reference the queried host; find_rule_handle passes
                # an address, but the list command itself has no saddr -> we echo all.
                r.stdout = "".join(
                    f'ip saddr {a} drop comment "NetAudit-IDS-Temporary" # handle {hh}\n'
                    for a, hh in self.blocked.items())
            elif command[:2] == ["nft", "delete"]:
                h = command[-1]
                self.blocked = {a: hh for a, hh in self.blocked.items() if hh != h}
            return r

    def test_release_all_removes_every_block(self):
        fake = self._FakeNft()
        enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake)
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            enf.block("203.0.113.10", ttl=9999)
            enf.block("203.0.113.11", ttl=9999)
            self.assertEqual(len(enf.active_blocks()), 2)
            released = enf.release_all()
        self.assertEqual(sorted(released), ["203.0.113.10", "203.0.113.11"])
        self.assertEqual(enf.active_blocks(), [])
        self.assertEqual(fake.blocked, {}, "release_all must delete the nft rules")

    def test_ledger_records_and_release_stale_cleans(self):
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "blocks.json")
            fake = self._FakeNft()
            enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake, ledger_path=ledger)
            with patch("firewall_adapters.platform.system", return_value="Linux"):
                enf.block("203.0.113.20", ttl=9999)
            # ledger persisted the address (not the handle)
            with open(ledger, encoding="utf-8") as fh:
                self.assertIn("203.0.113.20", json.load(fh)["blocked"])
            # simulate a crash: forget in-memory state but leave the rule + ledger
            enf._active.clear()
            with patch("firewall_adapters.platform.system", return_value="Linux"):
                released = firewall_adapters.FirewallEnforcer.release_stale_blocks(ledger, runner=fake)
            self.assertEqual(released, ["203.0.113.20"])
            self.assertEqual(fake.blocked, {}, "stale recovery must remove the leftover rule")
            with open(ledger, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["blocked"], [])

    def test_stale_recovery_re_resolves_by_comment_not_stored_handle(self):
        # A handle stored before a firewall reload is meaningless; recovery must
        # re-resolve via find_rule_handle (comment+exact host), never delete blindly.
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "blocks.json")
            with open(ledger, "w", encoding="utf-8") as fh:
                json.dump({"blocked": ["203.0.113.30"]}, fh)
            fake = self._FakeNft()
            fake.blocked["203.0.113.30"] = "77"  # present with a NEW handle after reload
            with patch("firewall_adapters.platform.system", return_value="Linux"):
                released = firewall_adapters.FirewallEnforcer.release_stale_blocks(ledger, runner=fake)
            self.assertEqual(released, ["203.0.113.30"])
            self.assertEqual(fake.blocked, {})

    def test_no_ledger_path_is_in_memory_only(self):
        fake = self._FakeNft()
        enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake)  # no ledger
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            self.assertTrue(enf.block("203.0.113.40", ttl=9999))
        self.assertEqual(enf.active_blocks(), ["203.0.113.40"])  # must not crash on ledger write

    def test_chain_constants_drive_commands(self):
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            default = firewall_adapters.block_command("203.0.113.1")
            orig = (firewall_adapters.NFT_HOOK_FAMILY, firewall_adapters.NFT_HOOK_TABLE, firewall_adapters.NFT_HOOK_CHAIN)
            try:
                firewall_adapters.NFT_HOOK_FAMILY = "inet"
                firewall_adapters.NFT_HOOK_TABLE = "custom"
                firewall_adapters.NFT_HOOK_CHAIN = "dropzone"
                custom = firewall_adapters.block_command("203.0.113.1")
            finally:
                (firewall_adapters.NFT_HOOK_FAMILY, firewall_adapters.NFT_HOOK_TABLE,
                 firewall_adapters.NFT_HOOK_CHAIN) = orig
        self.assertEqual(default[3:6], ["inet", "filter", "input"])
        self.assertEqual(custom[3:6], ["inet", "custom", "dropzone"])


# Round 10 (Module K - Web Dashboard): filter robustness, session purge, history guard.

class FilterSeverityTests(unittest.TestCase):
    def test_unknown_severity_never_hidden(self):
        # The visibility filter drives a security tool: an unexpected/missing severity
        # must rank as most-severe (0) so a finding is never silently dropped. A bare
        # .index() used to raise ValueError and crash the whole report render.
        self.assertEqual(netaudit.severity_rank("BOGUS"), 0)
        self.assertEqual(netaudit.severity_rank("CRITICAL"), 0)
        self.assertEqual(netaudit.severity_rank("LOW"), netaudit.SEV_ORDER.index("LOW"))
        report = {"hosts": [{"ip": "1.1.1.1", "findings": [
            {"severity": "BOGUS", "title": "future label"},
            {"title": "no severity key"},
            {"severity": "LOW", "title": "low"},
        ]}]}
        netaudit.filter_report_findings(report, "HIGH")
        kept = [f.get("title") for f in report["hosts"][0]["findings"]]
        self.assertIn("future label", kept)   # unknown kept, not hidden
        self.assertIn("no severity key", kept)  # missing kept, not hidden
        self.assertNotIn("low", kept)          # LOW filtered when HIGH requested

    def test_web_filter_report_delegates_without_crashing(self):
        # web_monitor.filter_report now delegates to the CLI helper and must not raise
        # on a malformed finding (previously a bad severity -> 500 on every request).
        report = {"hosts": [{"findings": [{"severity": "WAT"}]}]}
        web_monitor.filter_report(report, "MEDIUM")
        self.assertEqual(len(report["hosts"][0]["findings"]), 1)


class SessionPurgeTests(unittest.TestCase):
    def test_expired_sessions_and_stale_buckets_dropped(self):
        old_sess = dict(web_monitor.SESSIONS)
        old_attempts = dict(web_monitor.LOGIN_ATTEMPTS)
        try:
            now = time.time()
            web_monitor.SESSIONS.clear()
            web_monitor.LOGIN_ATTEMPTS.clear()
            web_monitor.SESSIONS["fresh"] = {"created": now, "csrf": "a", "role": "admin"}
            web_monitor.SESSIONS["expired"] = {"created": now - web_monitor.SESSION_TTL - 100,
                                               "csrf": "b", "role": "admin"}
            web_monitor.LOGIN_ATTEMPTS["10.0.0.1"] = [now - 5]  # recent -> keep
            web_monitor.LOGIN_ATTEMPTS["10.0.0.2"] = [now - web_monitor.LOGIN_WINDOW - 100]  # stale -> drop
            web_monitor._purge_expired_state()
            self.assertIn("fresh", web_monitor.SESSIONS)
            self.assertNotIn("expired", web_monitor.SESSIONS)
            self.assertIn("10.0.0.1", web_monitor.LOGIN_ATTEMPTS)
            self.assertNotIn("10.0.0.2", web_monitor.LOGIN_ATTEMPTS)
        finally:
            web_monitor.SESSIONS.clear()
            web_monitor.LOGIN_ATTEMPTS.clear()
            web_monitor.SESSIONS.update(old_sess)
            web_monitor.LOGIN_ATTEMPTS.update(old_attempts)


class HistoryReportGuardTests(unittest.TestCase):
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
        web_monitor.write_auth_record("pw-for-history-test")
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, patches, http.client

    def _get(self, client_mod, port, path, cookie):
        conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("GET", path, headers={"Cookie": cookie})
        r = conn.getresponse(); body = r.read().decode(); conn.close()
        return r.status, body

    def test_malformed_history_entry_returns_404_not_500(self):
        server, patches, client_mod = self._server()
        old_hist = web_monitor.HISTORY
        try:
            port = server.server_address[1]
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/login", json.dumps({"password": "pw-for-history-test"}),
                         {"Content-Type": "application/json"})
            r = conn.getresponse(); hdr = dict(r.getheaders()); r.read(); conn.close()
            cookie = hdr["Set-Cookie"].split(";")[0]
            # entry with an id but NO "report" key, plus an entry with no id at all
            web_monitor.HISTORY = [{"id": "no-report"}, {"status": "complete"}]
            status_missing, _ = self._get(client_mod, port, "/api/history/report?id=no-report", cookie)
            self.assertEqual(status_missing, 404)  # was: KeyError inside handler -> 500
            status_none, _ = self._get(client_mod, port, "/api/history/report?id=ghost", cookie)
            self.assertEqual(status_none, 404)
            # a well-formed entry returns the report
            web_monitor.HISTORY = [{"id": "good", "report": {"hosts": []}}]
            status_ok, body = self._get(client_mod, port, "/api/history/report?id=good", cookie)
            self.assertEqual(status_ok, 200)
            self.assertIn("report", json.loads(body))
        finally:
            web_monitor.HISTORY = old_hist
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


# Round 11 (Module L - SQLite Storage): queryable alert log + corrupt-row guard.

def _mk_alert(i, severity="LOW", rule_id="R", source="10.0.0.1", created=None, status="Needs Review"):
    return {"id": f"a{i}", "created": created if created is not None else float(i),
            "severity": severity, "rule_id": rule_id, "source": source, "title": f"t{i}",
            "evidence": {"k": i}, "action": "alert-only", "confidence": "HIGH",
            "risk_score": float(i), "status": status}


class AlertQueryTests(unittest.TestCase):
    def _db(self, d):
        return ids_storage.open_store(Path(d) / "ids.sqlite3")

    def test_query_filters_by_severity_and_rule_and_source(self):
        with tempfile.TemporaryDirectory() as d:
            db = self._db(d)
            try:
                ids_storage.save_alert(db, _mk_alert(1, severity="HIGH", rule_id="SWEEP", source="1.1.1.1"))
                ids_storage.save_alert(db, _mk_alert(2, severity="LOW", rule_id="BRUTE", source="2.2.2.2"))
                ids_storage.save_alert(db, _mk_alert(3, severity="HIGH", rule_id="BRUTE", source="3.3.3.3"))
                self.assertEqual({a["id"] for a in ids_storage.query_alerts(db, severity="HIGH")}, {"a1", "a3"})
                self.assertEqual({a["id"] for a in ids_storage.query_alerts(db, rule_id="BRUTE")}, {"a2", "a3"})
                self.assertEqual({a["id"] for a in ids_storage.query_alerts(db, source="2.2.2.2")}, {"a2"})
                self.assertEqual({a["id"] for a in ids_storage.query_alerts(db, severity="HIGH", rule_id="BRUTE")}, {"a3"})
            finally:
                db.close()

    def test_query_time_window(self):
        with tempfile.TemporaryDirectory() as d:
            db = self._db(d)
            try:
                for i in range(1, 6):
                    ids_storage.save_alert(db, _mk_alert(i, created=100.0 + i))
                window = ids_storage.query_alerts(db, since=102.0, until=105.0)
                self.assertEqual({a["id"] for a in window}, {"a2", "a3", "a4"})  # [since, until)
            finally:
                db.close()

    def test_corrupt_evidence_row_does_not_break_list(self):
        with tempfile.TemporaryDirectory() as d:
            db = self._db(d)
            try:
                ids_storage.save_alert(db, _mk_alert(1))
                ids_storage.save_alert(db, _mk_alert(2))
                # corrupt one row's JSON directly, as a partially-written/attacked DB would
                db.execute("UPDATE ids_alerts SET evidence_json='{not valid json' WHERE id='a1'")
                db.commit()
                rows = ids_storage.list_alerts(db)  # previously: json.loads raised -> whole list dead
                self.assertEqual(len(rows), 2)
                corrupt = next(r for r in rows if r["id"] == "a1")
                self.assertEqual(corrupt["evidence"], {})  # degrades safely
                self.assertEqual(next(r for r in rows if r["id"] == "a2")["evidence"], {"k": 2})
            finally:
                db.close()


class AlertSummaryTests(unittest.TestCase):
    def test_summary_counts_beyond_page_limit(self):
        with tempfile.TemporaryDirectory() as d:
            db = ids_storage.open_store(Path(d) / "ids.sqlite3")
            try:
                # Insert 1005 rows in one transaction (fast), so we prove the summary is not
                # capped at the list page limit (1000) the old dashboard path used.
                rows = [(f"a{i}", float(i), "HIGH" if i % 2 else "LOW", "R", "1.1.1.1", "t",
                         "{}", "alert-only", "HIGH", 1.0, "Needs Review") for i in range(1005)]
                db.executemany("INSERT INTO ids_alerts VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
                db.commit()
                self.assertEqual(len(ids_storage.list_alerts(db, 1000)), 1000)  # page is capped
                self.assertEqual(ids_storage.count_alerts(db), 1005)           # total is not
                summary = ids_storage.severity_summary(db)
                self.assertEqual(sum(summary.values()), 1005)
                self.assertEqual(summary["HIGH"], 502)   # odd i in 0..1004
                self.assertEqual(summary["LOW"], 503)    # even i in 0..1004
                self.assertEqual(ids_storage.count_alerts(db, severity="LOW"), 503)
            finally:
                db.close()


class AlertStatusTests(unittest.TestCase):
    def test_set_status_updates_validates_and_flags_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            db = ids_storage.open_store(Path(d) / "ids.sqlite3")
            try:
                ids_storage.save_alert(db, _mk_alert(1, status="Needs Review"))
                self.assertTrue(ids_storage.set_alert_status(db, "a1", "Acknowledged"))
                self.assertEqual(ids_storage.list_alerts(db)[0]["status"], "Acknowledged")
                # filtered query can now find by triage state
                self.assertEqual({a["id"] for a in ids_storage.query_alerts(db, status="Acknowledged")}, {"a1"})
                with self.assertRaises(ValueError):
                    ids_storage.set_alert_status(db, "a1", "rm -rf /")   # not a real status token
                self.assertFalse(ids_storage.set_alert_status(db, "ghost", "Dismissed"))  # unknown id
            finally:
                db.close()


class AlertIndexTests(unittest.TestCase):
    def test_open_store_creates_query_indexes(self):
        with tempfile.TemporaryDirectory() as d:
            db = ids_storage.open_store(Path(d) / "ids.sqlite3")
            try:
                names = {r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='ids_alerts'")}
                self.assertTrue({"idx_ids_alerts_created", "idx_ids_alerts_severity",
                                 "idx_ids_alerts_rule", "idx_ids_alerts_status"} <= names)
            finally:
                db.close()


# Round 12 (Modules M + N): OSV->service connection, and richer local-network evidence.

_OSV_VULN = {
    "id": "GHSA-4x3r-example",
    "summary": "Example package flaw",
    "modified": "2024-05-01T00:00:00Z",
    "aliases": ["CVE-2024-9999", "GHSA-4x3r-example"],
    "affected": [
        {"package": {"name": "example-pkg", "ecosystem": "PyPI"},
         "ranges": [{"type": "ECOSYSTEM", "events": [
             {"introduced": "0"}, {"fixed": "1.2.3"}]}],
         "versions": ["1.0.0", "1.2.0", "1.2.2"]},
    ],
}


class OsvAdvisoryTests(unittest.TestCase):
    def test_osv_to_advisory_keeps_version_boundaries(self):
        rec = cve_database.osv_to_advisory(_OSV_VULN)
        self.assertEqual(rec["package"], "example-pkg")
        self.assertEqual(rec["ecosystem"], "PyPI")
        self.assertEqual(rec["fixed"], "1.2.3")
        self.assertEqual(rec["fixed_versions"], ["1.2.3"])
        self.assertIn("CVE-2024-9999", rec["cves"])
        self.assertEqual(rec["introduced"], "0")

    def test_as_matchable_advisories_shape_matches_the_matcher(self):
        database = {"schema": 2, "advisories": [cve_database.osv_to_advisory(_OSV_VULN)]}
        advisories = cve_database.as_matchable_advisories(database)
        # now carries the introduced lower bound too, so a version BELOW introduced is
        # not falsely flagged (the reviewer's CVE-accuracy point).
        self.assertEqual(advisories, [{"product": "example-pkg", "introduced": "0",
                                       "below": "1.2.3", "last_affected": None,
                                       "cve": "CVE-2024-9999", "source": "OSV",
                                       "ecosystem": "PyPI"}])

    def test_introduced_lower_bound_prevents_false_positive(self):
        # A range introduced at 2.0, fixed at 2.1: version 1.0 (predates the flaw) must
        # NOT be flagged, while 2.0.x IS.
        vuln = {"id": "GHSA-r", "aliases": ["CVE-2024-1"],
                "affected": [{"package": {"name": "lib", "ecosystem": "PyPI"},
                              "ranges": [{"events": [{"introduced": "2.0"}, {"fixed": "2.1"}]}]}]}
        advisories = cve_database.as_matchable_advisories({"advisories": [cve_database.osv_to_advisory(vuln)]})
        self.assertEqual(advanced_audit.match_cve_advisories([{"product": "lib", "version": "1.0"}], advisories), [])
        self.assertEqual([m["cve"] for m in advanced_audit.match_cve_advisories(
            [{"product": "lib", "version": "2.0.5"}], advisories)], ["CVE-2024-1"])

    def test_last_affected_inclusive_upper_bound(self):
        # last_affected is INCLUSIVE: 1.5 == last_affected is vulnerable; 1.6 is not.
        vuln = {"id": "GHSA-la", "aliases": ["CVE-2024-2"],
                "affected": [{"package": {"name": "sock", "ecosystem": "PyPI"},
                              "ranges": [{"events": [{"introduced": "1.0"}, {"last_affected": "1.5"}]}]}]}
        advisories = cve_database.as_matchable_advisories({"advisories": [cve_database.osv_to_advisory(vuln)]})
        self.assertTrue(advanced_audit.match_cve_advisories([{"product": "sock", "version": "1.5"}], advisories))
        self.assertEqual(advanced_audit.match_cve_advisories([{"product": "sock", "version": "1.6"}], advisories), [])

    def test_osv_cache_end_to_end_matches_a_detected_service(self):
        # The whole point: OSV data now reaches the matcher against a detected service.
        database = {"advisories": [cve_database.osv_to_advisory(_OSV_VULN)]}
        advisories = cve_database.as_matchable_advisories(database)
        services = [{"product": "example-pkg", "version": "1.2.0"}]
        matches = advanced_audit.match_cve_advisories(services, advisories)
        self.assertEqual([m["cve"] for m in matches], ["CVE-2024-9999"])
        # a version at/above the fix must NOT match
        self.assertEqual(advanced_audit.match_cve_advisories(
            [{"product": "example-pkg", "version": "1.2.3"}], advisories), [])

    def test_update_osv_query_stores_version_data(self):
        import urllib.request
        from unittest.mock import patch, MagicMock
        payload = json.dumps({"vulns": [_OSV_VULN]}).encode("utf-8")
        fake = MagicMock()
        fake.read.return_value = payload
        fake.__enter__.return_value = fake
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "cve.json")
            with patch.object(urllib.request, "urlopen", return_value=fake):
                db = cve_database.update_osv(path, "example-pkg", "PyPI")
            adv = db["advisories"][0]
            self.assertEqual(adv["fixed_versions"], ["1.2.3"])
            self.assertEqual(db["schema"], 2)

    def test_ecosystem_gate_is_single_source(self):
        # The dashboard allowlist must equal the gate update_osv actually enforces.
        self.assertEqual(set(web_monitor.CVE_ECOSYSTEMS), set(cve_database.OSV_ECOSYSTEMS))
        self.assertIn("RubyGems", cve_database.OSV_ECOSYSTEMS)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                cve_database.update_osv(Path(d) / "cve.json", "pkg", "TotallyBogus")


class LocalNetworkAuditTests(unittest.TestCase):
    def test_ipv6_arp_parsed_without_mistaking_mac_for_ip(self):
        rows = local_network_audit._parse_arp(
            "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "fe80::1")
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(rows[0]["interface"], "eth0")
        self.assertEqual(rows[0]["state"], "reachable")
        # a bare MAC (no address) must not be turned into a bogus IPv6 host entry
        self.assertEqual(local_network_audit._parse_arp("aa:bb:cc:dd:ee:ff"), [])

    def test_windows_arp_interface_header_carried(self):
        rows = local_network_audit._parse_arp(
            "Interface: 192.168.1.5 --- 0xb\n"
            "  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic")
        self.assertEqual(rows[0]["interface"], "192.168.1.5")
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:ff")

    def test_ipv6_dns_resolvers_captured(self):
        resolvers = local_network_audit._parse_resolvers(
            "nameserver 2001:db8::1\nnameserver 192.0.2.1")
        self.assertIn("2001:db8::1", resolvers)
        self.assertIn("192.0.2.1", resolvers)

    def test_linux_dhcp_from_lease_file(self):
        with tempfile.TemporaryDirectory() as d:
            lease = Path(d) / "dhclient-eth0.leases"
            lease.write_text("lease {\n  option dhcp-server-identifier 10.0.0.1;\n}\n",
                             encoding="utf-8")
            with patch.object(local_network_audit, "_LEASE_GLOBS",
                              [str(Path(d) / "dhclient*.leases")]):
                servers, sources = local_network_audit._read_linux_dhcp()
            self.assertEqual(servers, ["10.0.0.1"])
            self.assertEqual(len(sources), 1)

    def test_collect_reports_availability(self):
        from unittest.mock import patch
        with patch.object(local_network_audit, "platform") as pm, \
             patch.object(local_network_audit, "command", side_effect=[
                 "DNS Servers . . . . . . : 192.168.1.1\n   DHCP Server . . . . . . . . . : 192.168.1.254",
                 "  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic"]):
            pm.system.return_value = "Windows"
            result = local_network_audit.collect_local_network()
        self.assertEqual(result["dns"][0]["resolver"], "192.168.1.1")
        self.assertEqual(result["dhcp"][0]["server"], "192.168.1.254")
        self.assertTrue(result["availability"]["dns"])
        self.assertTrue(result["availability"]["arp"])
        self.assertTrue(result["availability"]["dhcp"])


# Round 13 (Modules O + P): signature backends + packaging entry-point wiring.

class SignatureAuditTests(unittest.TestCase):
    def test_unsigned_when_no_detached_signature(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "app.bin"
            target.write_bytes(b"data")
            result = signature_audit.verify_gpg_signature(str(target))
        self.assertEqual(result["status"], "unsigned")

    def test_gpg_good_signature_maps_to_valid_with_signer(self):
        from unittest.mock import patch, MagicMock
        run = MagicMock(return_value=MagicMock(returncode=0, stdout="",
                         stderr="gpg: Good signature from \"Bob <b@example>\" [ultimate]"))
        with patch.object(signature_audit.os.path, "isfile", return_value=True), \
             patch.object(signature_audit.shutil, "which", return_value="/usr/bin/gpg"), \
             patch.object(signature_audit.subprocess, "run", run):
            result = signature_audit.verify_gpg_signature("/tmp/app.tar.gz")
        self.assertEqual(result["status"], "Valid")
        self.assertEqual(result["signer"], "Bob <b@example>")

    def test_gpg_bad_signature_maps_to_invalid(self):
        from unittest.mock import patch, MagicMock
        run = MagicMock(return_value=MagicMock(returncode=1, stdout="", stderr="gpg: BAD signature"))
        with patch.object(signature_audit.os.path, "isfile", return_value=True), \
             patch.object(signature_audit.shutil, "which", return_value="/usr/bin/gpg"), \
             patch.object(signature_audit.subprocess, "run", run):
            result = signature_audit.verify_gpg_signature("/tmp/app.tar.gz")
        self.assertEqual(result["status"], "Invalid")

    def test_windows_non_object_json_does_not_crash(self):
        from unittest.mock import patch, MagicMock
        run = MagicMock(return_value=MagicMock(stdout="5", stderr=""))  # ConvertTo-Json scalar
        with patch.object(signature_audit.shutil, "which", return_value="powershell.exe"), \
             patch.object(signature_audit.subprocess, "run", run):
            result = signature_audit.verify_windows_signature("C:\\x.exe")
        self.assertEqual(result["status"], "Unknown")

    def test_parse_authenticode_string_status(self):
        self.assertEqual(signature_audit._parse_authenticode({"status": "Valid", "signer": "CN=Foo"})["status"], "Valid")
        self.assertEqual(signature_audit._parse_authenticode({"status": "NotSigned"})["status"], "NotSigned")

    def test_parse_authenticode_numeric_status(self):
        # ConvertTo-Json can emit the SignatureStatus enum as its integer value.
        self.assertEqual(signature_audit._parse_authenticode({"status": 0})["status"], "Valid")
        self.assertEqual(signature_audit._parse_authenticode({"status": 2})["status"], "NotSigned")

    def test_parse_authenticode_empty_is_unknown(self):
        self.assertEqual(signature_audit._parse_authenticode({})["status"], "Unknown")
        self.assertEqual(signature_audit._parse_authenticode(None)["status"], "Unknown")

    def test_windows_real_signed_system_file(self):
        import platform, shutil as _sh
        if platform.system().lower() != "windows" or not (_sh.which("powershell.exe") or _sh.which("pwsh.exe")):
            self.skipTest("Windows + PowerShell required")
        # This is the regression: the old $args[0] form returned "Unknown" for EVERY file.
        result = signature_audit.verify_windows_signature(r"C:\Windows\System32\cmd.exe")
        self.assertEqual(result["status"], "Valid", f"cmd.exe must be Valid, got {result}")
        self.assertIn("Microsoft", result.get("signer") or "")

    def test_verify_paths_aggregates_summary(self):
        from unittest.mock import patch
        with patch.object(signature_audit, "verify_signature", side_effect=[
                {"path": "a", "status": "Valid"}, {"path": "b", "status": "unsigned"},
                {"path": "c", "status": "Valid"}]):
            out = signature_audit.verify_paths(["a", "b", "c"])
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["summary"], {"Valid": 2, "unsigned": 1})


class PackagingEntryPointTests(unittest.TestCase):
    def test_install_links_agent_and_smoke_checks(self):
        text = (Path(__file__).resolve().parent.parent / "install.sh").read_text(encoding="utf-8")
        self.assertIn('AGENT_LINK="/usr/local/bin/netaudit-agent"', text)
        self.assertIn('ln -sf "$INSTALL_DIR/bin/netaudit-agent" "$AGENT_LINK"', text)
        # post-install smoke check must actually run the entry point
        self.assertIn('"$INSTALL_DIR/bin/netaudit" --version', text)

    def test_uninstall_removes_agent_link(self):
        text = (Path(__file__).resolve().parent.parent / "uninstall.sh").read_text(encoding="utf-8")
        self.assertIn('AGENT_LINK="/usr/local/bin/netaudit-agent"', text)
        self.assertIn('rm -f "$AGENT_LINK"', text)


# Round 14 (new-reviewer P1s): firewall re-block/ledger ordering, frozen integrity
# baseline, DNS QNAME parsing, scanner CVE connection.

class _FakeNft:
    """Fake nft runner simulating insert / -a list chain / delete by handle, with an
    optional set of addresses whose delete fails."""
    def __init__(self, fail_delete_for=()):
        self.inserts = []
        self.deletes = []
        self.rules = {}
        self._next = 100
        self.fail_delete_for = set(fail_delete_for)

    def __call__(self, command, **kwargs):
        class R:
            stdout, stderr, returncode = "", "", 0
        r = R()
        if command[:2] == ["nft", "insert"]:
            addr = command[command.index("saddr") + 1]
            self.inserts.append(addr)
            self._next += 1
            self.rules[addr] = str(self._next)
        elif command[:3] == ["nft", "-a", "list"]:
            r.stdout = "".join(
                f'ip saddr {a} drop comment "NetAudit-IDS-Temporary" # handle {h}\n'
                for a, h in self.rules.items())
        elif command[:2] == ["nft", "delete"]:
            handle = command[-1]
            addr = next((a for a, h in self.rules.items() if h == handle), None)
            self.deletes.append(addr)
            if addr in self.fail_delete_for:
                r.returncode = 1
            else:
                self.rules.pop(addr, None)
        return r


class FirewallReblockLedgerTests(unittest.TestCase):
    def test_reblock_same_address_does_not_stack_rules(self):
        fake = _FakeNft()
        enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake)
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            self.assertTrue(enf.block("198.51.100.5", ttl=300))
            self.assertTrue(enf.block("198.51.100.5", ttl=600))  # extend, not a 2nd rule
        self.assertEqual(fake.inserts.count("198.51.100.5"), 1)
        self.assertIn("198.51.100.5", enf._active)

    def test_failed_unblock_keeps_tracking_for_retry(self):
        fake = _FakeNft(fail_delete_for={"198.51.100.6"})
        enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake)
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            enf.block("198.51.100.6", ttl=300)
            self.assertFalse(enf.unblock("198.51.100.6"))
            self.assertIn("198.51.100.6", enf._active)  # not forgotten on failure

    def test_release_all_keeps_failed_removals(self):
        fake = _FakeNft(fail_delete_for={"198.51.100.8"})
        enf = firewall_adapters.FirewallEnforcer(enforce=True, runner=fake)
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            enf.block("198.51.100.7", ttl=300)
            enf.block("198.51.100.8", ttl=300)
            released = enf.release_all()
        self.assertEqual(sorted(released), ["198.51.100.7"])
        self.assertIn("198.51.100.8", enf._active)
        self.assertNotIn("198.51.100.7", enf._active)

    def test_gateway_cache_expires(self):
        import firewall_adapters as fw
        calls = {"n": 0}

        def fake_run(args, **kwargs):
            calls["n"] += 1

            class R:
                stdout, stderr, returncode = "default via 10.20.30.1 dev eth0", "", 0
            return R()

        orig_gw, orig_at = fw._GATEWAYS, fw._GATEWAYS_AT
        try:
            fw._GATEWAYS = None
            fw._GATEWAYS_AT = 0.0
            with patch.object(fw.subprocess, "run", side_effect=fake_run), \
                 patch.object(fw.platform, "system", return_value="Linux"):
                first = fw._default_gateways()
                self.assertIn("10.20.30.1", first)
                n_after_first = calls["n"]
                fw._default_gateways()  # within TTL -> cached, no new subprocess
                self.assertEqual(calls["n"], n_after_first)
                fw._GATEWAYS_AT = 0.0   # simulate expiry
                fw._default_gateways()
                self.assertGreater(calls["n"], n_after_first)  # recomputed
        finally:
            fw._GATEWAYS, fw._GATEWAYS_AT = orig_gw, orig_at


class IntegrityFrozenBaselineTests(unittest.TestCase):
    def test_trusted_baseline_frozen_on_drift(self):
        agent_service = __import__("agent_service")
        snap = AgentIntegrityWiringTests.make_snapshot(None, "aaa")
        snap_b = AgentIntegrityWiringTests.make_snapshot(None, "bbb")
        directory = tempfile.mkdtemp()
        path = Path(directory) / "baseline.json"
        try:
            # Every cycle must use a PATCHED snapshot: leaving a run_once() outside the
            # patch would collect the REAL host state, making the test non-deterministic
            # (a process/file change on the machine between cycles flipped "clean").
            with patch.object(agent_service, "snapshot", snap):
                agent_service.run_once(str(path))            # initial -> trusted=aaa
            with patch.object(agent_service, "snapshot", snap_b):
                second = agent_service.run_once(str(path))   # changed vs trusted
                third = agent_service.run_once(str(path))    # SAME bbb, trusted frozen -> still changed
                self.assertEqual(second["integrity"]["status"], "changed")
                self.assertEqual(third["integrity"]["status"], "changed")  # the fix: keeps alerting
                # operator rebases -> trusted becomes bbb, next cycle clean
                fourth = agent_service.run_once(str(path), rebase=True)
                self.assertEqual(fourth["integrity"]["status"], "rebased")
                fifth = agent_service.run_once(str(path))
                self.assertEqual(fifth["integrity"]["status"], "clean")
        finally:
            shutil.rmtree(directory, ignore_errors=True)


class DnsQnameTests(unittest.TestCase):
    def test_parse_dns_query_name(self):
        raw = bytes(12) + b"\x06google\x03com\x00" + b"\x00\x01\x00\x01"
        self.assertEqual(packet_capture.parse_dns_query_name(raw), "google.com")

    def test_parse_dns_query_name_rejects_truncated(self):
        raw = bytes(12) + b"\x0fgooglecomple"  # length byte says 15 but only 10 present
        self.assertIsNone(packet_capture.parse_dns_query_name(raw))

    def test_parse_dns_query_name_over_tcp(self):
        # DNS-over-TCP prepends a 2-byte length; the parser must skip it when told.
        msg = bytes(12) + b"\x06google\x03com\x00" + b"\x00\x01\x00\x01"
        tcp = b"\x00\x14" + msg
        self.assertEqual(packet_capture.parse_dns_query_name(tcp, over_tcp=True), "google.com")
        # without over_tcp the 2-byte prefix shifts everything -> not parsed as google.com
        self.assertNotEqual(packet_capture.parse_dns_query_name(tcp, over_tcp=False), "google.com")

    def test_build_event_tcp_dns_uses_tcp_framing(self):
        msg = bytes(12) + b"\x06google\x03com\x00" + b"\x00\x01\x00\x01"
        ev = packet_capture.build_event("10.0.0.5", "10.0.0.1", 51000, 53, "tcp", 1, raw=b"\x00\x14" + msg)
        self.assertEqual(ev.get("dns_qname"), "google.com")

    def test_build_event_attaches_dns_qname(self):
        raw = bytes(12) + b"\x06google\x03com\x00" + b"\x00\x01\x00\x01"
        event = packet_capture.build_event("10.0.0.5", "10.0.0.1", 51000, 53, "udp", 1, raw=raw)
        self.assertEqual(event.get("dns_qname"), "google.com")

    def test_engine_fires_on_parsed_encoded_qname(self):
        engine = ids_engine.IDSEngine(mode="detect")
        encoded = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0.exfil.example"
        out = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.8", "dst_ip": "1.1.1.1",
                             "dst_port": 53, "protocol": "udp", "dns_qname": encoded})
        dns = [a for a in out if a["rule_id"] == "DNS-TUNNEL-INDICATOR"]
        self.assertTrue(dns)
        self.assertEqual(dns[0]["evidence"]["parsed"], True)
        # a normal short name via qname does NOT fire
        self.assertFalse(ids_engine._dns_tunnel_signal("", qname="www.example.com")[0])


class ScannerCveConnectionTests(unittest.TestCase):
    def test_services_from_scan_only_versioned(self):
        report = {"hosts": [{"ip": "10.0.0.1", "services": {
            22: {"service": "ssh", "product": "OpenSSH", "version": "7.2"},
            80: {"service": "http"},  # no version -> excluded
            443: {"service": "https", "product": "nginx", "version": "1.18.0"},
        }}]}
        services = advanced_audit.services_from_scan(report)
        products = {s["product"] for s in services}
        self.assertEqual(products, {"OpenSSH", "nginx"})
        self.assertTrue(all(s["version"] for s in services))

    def test_load_advisories_accepts_both_shapes(self):
        with tempfile.TemporaryDirectory() as d:
            list_path = Path(d) / "adv.json"
            list_path.write_text(json.dumps([{"product": "openssh", "below": "8.0", "cve": "CVE-1"}]),
                                 encoding="utf-8")
            self.assertEqual(netaudit.load_advisories(str(list_path)),
                             [{"product": "openssh", "below": "8.0", "cve": "CVE-1"}])
            cache_path = Path(d) / "cve.json"
            cache = {"advisories": [cve_database.osv_to_advisory(_OSV_VULN)]}
            cache_path.write_text(json.dumps(cache), encoding="utf-8")
            converted = netaudit.load_advisories(str(cache_path))
            self.assertEqual(converted[0]["product"], "example-pkg")
            self.assertEqual(converted[0]["cve"], "CVE-2024-9999")
        self.assertEqual(netaudit.load_advisories(None), [])


class CliModuleWiringTests(unittest.TestCase):
    # The reviewer's P2: local_network_audit and signature_audit existed but were never
    # called in the main flow. These assert the CLI now invokes them (guarded, opt-in).
    def test_cli_wires_local_network(self):
        text = (Path(__file__).resolve().parent.parent / "netaudit.py").read_text(encoding="utf-8")
        self.assertIn('"--local-network"', text)
        self.assertIn("local_network_audit.collect_local_network()", text)

    def test_cli_wires_signature_check(self):
        text = (Path(__file__).resolve().parent.parent / "netaudit.py").read_text(encoding="utf-8")
        self.assertIn('"--check-signatures"', text)
        self.assertIn("signature_audit.verify_paths(args.check_signatures)", text)


class DashboardLogNoiseTests(unittest.TestCase):
    """A client disconnecting mid-request must not spew a traceback; handled server
    errors log one concise line. (The reviewer's 'output is messy' complaint.)"""

    def _capture(self, exc, fn):
        import io, contextlib
        try:
            raise exc
        except type(exc):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                fn()
            return buf.getvalue()

    def test_handle_error_silences_client_abort(self):
        out = self._capture(ConnectionResetError("client gone"),
                            lambda: web_monitor.DashboardServer.handle_error(None, None, ("1.2.3.4", 1)))
        self.assertEqual(out, "")  # routine abort -> nothing printed

    def test_handle_error_logs_unexpected_concisely(self):
        out = self._capture(ValueError("real bug"),
                            lambda: web_monitor.DashboardServer.handle_error(None, None, ("1.2.3.4", 1)))
        self.assertIn("dashboard request error", out)
        self.assertNotIn("Traceback", out)  # one line, not a stack (unless NETAUDIT_DEBUG)

    def test_log_server_error_is_single_line(self):
        out = self._capture(RuntimeError("boom"),
                            lambda: web_monitor._log_server_error("ctx", RuntimeError("boom")))
        self.assertIn("[!] ctx: RuntimeError: boom", out)
        self.assertNotIn("Traceback", out)


class MacOSSupportTests(unittest.TestCase):
    """macOS (BSD) paths: lsof listeners, launchctl services, scutil DNS, codesign,
    firewall unsupported-platform guard. Verified with mocked command output (no real Mac)."""

    LSOF = ("COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "Finder    500 matin   30u  IPv4  12345      0t0  TCP 127.0.0.1:22 (LISTEN)\n"
            "Python   1234 matin    5u  IPv6  67890      0t0  TCP [::1]:8080 (LISTEN)\n")

    def test_parse_lsof_listeners(self):
        rows = endpoint_audit.parse_lsof_listeners(self.LSOF)
        got = {(r["address"], r["port"]) for r in rows}
        self.assertIn(("127.0.0.1", 22), got)
        self.assertIn(("::1", 8080), got)
        self.assertEqual(next(r for r in rows if r["port"] == 22)["pid"], 500)

    def test_parse_launchctl_services(self):
        out = endpoint_audit.parse_launchctl_services(
            "PID\tStatus\tLabel\n-\t0\tcom.apple.WindowServer\n123\t0\tcom.apple.finder")
        self.assertEqual(out, [{"name": "com.apple.WindowServer", "state": "STOPPED"},
                               {"name": "com.apple.finder", "state": "RUNNING"}])

    def test_normalize_services_darwin(self):
        snap = {"platform": "darwin", "services":
                ["PID\tStatus\tLabel", "-\t0\tcom.apple.a", "9\t0\tcom.apple.b"]}
        self.assertEqual(endpoint_audit.normalize_services(snap),
                         [{"name": "com.apple.a", "state": "STOPPED"},
                          {"name": "com.apple.b", "state": "RUNNING"}])

    def test_collect_snapshot_darwin_uses_macos_commands(self):
        from unittest.mock import patch
        with patch.object(endpoint_audit.platform, "system", return_value="Darwin"), \
             patch.object(endpoint_audit, "_available", return_value=True), \
             patch.object(endpoint_audit, "run_readonly_command",
                          side_effect=[self.LSOF, "", "PID USER COMM\n500 matin Finder",
                                       "PID\tStatus\tLabel\n9\t0\tcom.apple.x"]) as rr:
            snap = endpoint_audit.collect_snapshot()
        self.assertEqual(snap["platform"], "darwin")
        self.assertTrue(any(l["port"] == 22 for l in snap["listeners"]))
        self.assertIn("com.apple.x", [s["name"] for s in endpoint_audit.normalize_services(snap)])
        # macOS uses lsof/launchctl, never ss/netstat -lntup
        called = [c.args[0][0] for c in rr.call_args_list]
        self.assertIn("lsof", called)
        self.assertIn("launchctl", called)
        self.assertNotIn("ss", called)

    def test_local_network_darwin_dns_and_dhcp(self):
        from unittest.mock import patch
        with patch.object(local_network_audit.platform, "system", return_value="Darwin"), \
             patch.object(local_network_audit, "command", side_effect=[
                 "DNS configuration\n  nameserver[0] : 192.168.1.1",
                 "? (192.168.1.20) at aa:bb:cc:dd:ee:ff on en0 ifa4",
                 "route to: default\ninterface: en0",
                 "server_identifier (ip): 192.168.1.1"]) as cmd:
            result = local_network_audit.collect_local_network()
        self.assertEqual(result["dns"][0]["resolver"], "192.168.1.1")
        self.assertEqual(result["arp"][0]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(result["dhcp"][0]["server"], "192.168.1.1")

    def test_verify_macos_signature_signed(self):
        from unittest.mock import patch, MagicMock
        run = MagicMock(return_value=MagicMock(returncode=0, stdout="",
                         stderr="Authority=Apple Mac OS Application Signing\nTeamIdentifier=ABCD"))
        with patch.object(signature_audit.shutil, "which", return_value="/usr/bin/codesign"), \
             patch.object(signature_audit.subprocess, "run", run):
            r = signature_audit.verify_macos_signature("/Applications/Foo.app")
        self.assertEqual(r["status"], "Valid")
        self.assertIn("Apple", r["signer"])

    def test_verify_macos_signature_unsigned(self):
        from unittest.mock import patch, MagicMock
        run = MagicMock(return_value=MagicMock(returncode=1, stdout="",
                         stderr="code object is not signed at all"))
        with patch.object(signature_audit.shutil, "which", return_value="/usr/bin/codesign"), \
             patch.object(signature_audit.subprocess, "run", run):
            r = signature_audit.verify_macos_signature("/tmp/x")
        self.assertEqual(r["status"], "NotSigned")

    def test_verify_signature_dispatches_darwin_to_codesign(self):
        from unittest.mock import patch
        with patch.object(signature_audit, "verify_macos_signature", return_value={"status": "Valid"}) as m, \
             patch("platform.system", return_value="Darwin"):
            signature_audit.verify_signature("/Applications/Foo.app")
        m.assert_called_once()

    def test_firewall_unsupported_on_macos(self):
        from unittest.mock import patch
        with patch.object(firewall_adapters.platform, "system", return_value="Darwin"):
            r = firewall_adapters.apply_block("198.51.100.9", enforce=True)
        self.assertFalse(r["enforced"])
        self.assertEqual(r["reason"], "unsupported-platform")


class OuiVendorTests(unittest.TestCase):
    def test_expanded_prefixes_resolve(self):
        self.assertEqual(netaudit.mac_vendor("00:00:0C:11:22:33"), "Cisco")
        self.assertEqual(netaudit.mac_vendor("AC:61:1E:00:00:01"), "DJI")
        self.assertEqual(netaudit.mac_vendor("10:86:F4:AA:BB:CC"), "Huawei")
        self.assertEqual(netaudit.mac_vendor("00:0C:42:00:00:01"), "MikroTik")

    def test_load_oui_file_parses_ieee_formats(self):
        with tempfile.TemporaryDirectory() as d:
            oui = Path(d) / "oui.txt"
            oui.write_text(
                "00-00-0C   (hex)        CISCO SYSTEMS, INC.\n"
                "00000C     (base 16)        CISCO SYSTEMS, INC.\n"
                "AA-BB-CC   (hex)        ACME WIDGETS LTD\n"
                "AABBCC     (base 16)        ACME WIDGETS LTD\n"
                "garbage line that is not an oui\n",
                encoding="utf-8")
            before = len(netaudit.OUI_VENDORS)
            added = netaudit.load_oui_file(str(oui))
            self.assertGreaterEqual(added, 1)  # AA:BB:CC is new; 00:00:0C already curated
            self.assertEqual(netaudit.OUI_VENDORS.get("AA:BB:CC"), "ACME WIDGETS LTD")
            # existing curated entry must NOT be overwritten by the file
            self.assertEqual(netaudit.OUI_VENDORS["00:00:0C"], "Cisco")
            netaudit.OUI_VENDORS.pop("AA:BB:CC", None)  # don't leak into other tests

    def test_mac_vendor_lazy_loads_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            oui = Path(d) / "oui.txt"
            oui.write_text("DD-EE-FF   (hex)        LAZY TEST CORP\n", encoding="utf-8")
            netaudit._OUI_LOADED = False
            netaudit.OUI_VENDORS.pop("DD:EE:FF", None)
            try:
                with patch.dict(os.environ, {"NETAUDIT_OUI_FILE": str(oui)}):
                    self.assertEqual(netaudit.mac_vendor("DD:EE:FF:00:00:01"), "LAZY TEST CORP")
            finally:
                netaudit.OUI_VENDORS.pop("DD:EE:FF", None)
                netaudit._OUI_LOADED = False


class TopologyMapperTests(unittest.TestCase):
    """Network Topology Mapper backend: nodes/edges from scan + IDS, gateway links, diff."""

    REPORT = {"hosts": [
        {"ip": "192.168.1.10", "mac": "AA:BB:CC:DD:EE:01", "vendor": "Apple",
         "services": {"443": {}, "80": {}}, "findings": [{"severity": "HIGH"}, {"severity": "LOW"}],
         "os_guess": {"guess": "iOS"}},
        {"ip": "192.168.1.20", "services": {"22": {}}, "findings": []},
    ]}
    ALERTS = [
        {"source": "192.168.1.10", "rule_id": "NET-PORT-SWEEP", "severity": "HIGH",
         "evidence": {"destination": "192.168.1.50"}},
        {"source": "10.0.0.9", "rule_id": "AUTH-BRUTE-FORCE", "severity": "HIGH",
         "evidence": {"destination": "192.168.1.20:22"}},
    ]

    def test_nodes_from_scan_gateway_and_local(self):
        t = web_monitor.build_topology(self.REPORT, [], ["192.168.1.1"], "192.168.1.5")
        byid = {n["id"]: n for n in t["nodes"]}
        self.assertEqual(byid["192.168.1.1"]["type"], "gateway")
        self.assertEqual(byid["192.168.1.5"]["type"], "local")
        self.assertEqual(byid["192.168.1.10"]["type"], "host")
        self.assertEqual(byid["192.168.1.10"]["vendor"], "Apple")
        self.assertEqual(byid["192.168.1.10"]["ports"], [80, 443])
        self.assertEqual(byid["192.168.1.10"]["max_severity"], "HIGH")

    def test_observed_edges_from_ids(self):
        t = web_monitor.build_topology(self.REPORT, self.ALERTS, ["192.168.1.1"], None)
        observed = {(e["from"], e["to"]) for e in t["edges"] if e["kind"] == "observed"}
        self.assertIn(("192.168.1.10", "192.168.1.50"), observed)
        # brute-force destination '192.168.1.20:22' must be normalized to the IP
        self.assertIn(("10.0.0.9", "192.168.1.20"), observed)
        # 192.168.1.50 (only seen in IDS) becomes an observed node
        self.assertIn("192.168.1.50", {n["id"] for n in t["nodes"]})

    def test_gateway_lan_links_same_subnet(self):
        t = web_monitor.build_topology(self.REPORT, [], ["192.168.1.1"], None)
        lan = {(e["from"], e["to"]) for e in t["edges"] if e["kind"] == "lan"}
        self.assertIn(("192.168.1.1", "192.168.1.10"), lan)
        self.assertIn(("192.168.1.1", "192.168.1.20"), lan)

    def test_diff_marks_added_and_removed(self):
        t = web_monitor.build_topology(self.REPORT, [], ["192.168.1.1"], None)
        baseline = {"nodes": [{"id": "192.168.1.10", "type": "host"},
                              {"id": "192.168.1.99", "type": "host"},
                              {"id": "192.168.1.1", "type": "gateway"}],
                    "edges": [{"from": "192.168.1.1", "to": "192.168.1.10", "kind": "lan"}]}
        d = web_monitor.diff_topology(t, baseline)
        self.assertTrue(d["changes"]["has_baseline"])
        self.assertIn("192.168.1.20", d["changes"]["added_nodes"])
        self.assertIn("192.168.1.99", d["changes"]["removed_nodes"])
        self.assertIn(["192.168.1.1", "192.168.1.20"], d["changes"]["added_edges"])

    def test_no_report_yields_empty_but_valid(self):
        t = web_monitor.build_topology(None, None, None, None)
        self.assertEqual(t["nodes"], [])
        self.assertEqual(t["edges"], [])
        self.assertEqual(t["summary"]["nodes"], 0)

    def test_clean_ip_variants(self):
        self.assertEqual(web_monitor._topology_clean_ip("10.0.0.5:445"), "10.0.0.5")
        self.assertEqual(web_monitor._topology_clean_ip("[::1]:6379"), "::1")
        self.assertEqual(web_monitor._topology_clean_ip("fe80::1%eth0"), "fe80::1")
        self.assertIsNone(web_monitor._topology_clean_ip("garbage"))


class TopologyApiTests(unittest.TestCase):
    """End-to-end: the dashboard /api/topology route is wired, auth-gated and returns a
    well-formed graph; /api/topology/save establishes a baseline."""

    def _server(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        tmp = tempfile.mkdtemp(); root = Path(tmp).resolve()
        patches = []
        for target, value in (("AUTH_FILE", root / "auth.json"), ("WEB_DATA_DIR", root / "web-data"),
                              ("IDS_DB", root / "ids.sqlite3"), ("STATE_DIR", root),
                              ("TOPOLOGY_BASELINE_FILE", root / "topology-baseline.json"),
                              ("INTEGRITY_ROOTS", []), ("SECURE_COOKIES", False)):
            p = patch.object(web_monitor, target, value); p.start(); patches.append(p)
        os.makedirs(root / "web-data", exist_ok=True)
        web_monitor.write_auth_record("pw-for-topo")
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, patches, http.client

    def _req(self, client_mod, port, method, path, cookie, body=None):
        import json as _json
        conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
        headers = {"Cookie": cookie}
        data = None
        if body is not None:
            data = _json.dumps(body); headers["Content-Type"] = "application/json"
        conn.request(method, path, data, headers)
        r = conn.getresponse(); payload = r.read().decode(); conn.close()
        return r.status, payload

    def test_topology_endpoint_returns_graph_and_saves_baseline(self):
        from unittest.mock import patch
        server, patches, client_mod = self._server()
        old_report = web_monitor.STATE.get("report")
        try:
            port = server.server_address[1]
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/login", json.dumps({"password": "pw-for-topo"}),
                         {"Content-Type": "application/json"})
            r = conn.getresponse(); hdr = dict(r.getheaders()); r.read(); conn.close()
            cookie = hdr["Set-Cookie"].split(";")[0]
            csrf = json.loads(self._req(client_mod, port, "GET", "/api/me", cookie)[1])["csrf_token"]
            web_monitor.STATE["report"] = TopologyMapperTests.REPORT
            with patch.object(firewall_adapters, "_default_gateways", return_value={"192.168.1.1"}), \
                 patch.object(netaudit, "detect_local_ip", return_value="192.168.1.5"):
                status, body = self._req(client_mod, port, "GET", "/api/topology", cookie)
                self.assertEqual(status, 200)
                topo = json.loads(body)["topology"]
                ids = {n["id"] for n in topo["nodes"]}
                self.assertIn("192.168.1.10", ids)
                self.assertIn("192.168.1.1", ids)
                self.assertFalse(topo["changes"]["has_baseline"])
                # save baseline (write endpoints need CSRF)
                conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
                conn.request("POST", "/api/topology/save", "{}",
                             {"Cookie": cookie, "Content-Type": "application/json", "X-CSRF-Token": csrf})
                r = conn.getresponse(); r.read(); conn.close()
                self.assertEqual(r.status, 200)
                _, body2 = self._req(client_mod, port, "GET", "/api/topology", cookie)
                self.assertTrue(json.loads(body2)["topology"]["changes"]["has_baseline"])
        finally:
            web_monitor.STATE["report"] = old_report
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()

    def test_topology_requires_auth(self):
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            status, _ = self._req(client_mod, port, "GET", "/api/topology", "")
            self.assertIn(status, (401, 403))  # not reachable without a session
        finally:
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


    def test_topology_reflects_newly_scanned_device(self):
        # The reported complaint: a device joined the LAN and "Refresh" showed nothing.
        # The map is built from the latest scan report, so once a scan discovers the
        # phone it must appear. This locks that data contract end-to-end via HTTP.
        from unittest.mock import patch
        server, patches, client_mod = self._server()
        old_report = web_monitor.STATE.get("report")
        try:
            port = server.server_address[1]
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/login", json.dumps({"password": "pw-for-topo"}),
                         {"Content-Type": "application/json"})
            r = conn.getresponse(); hdr = dict(r.getheaders()); r.read(); conn.close()
            cookie = hdr["Set-Cookie"].split(";")[0]
            with patch.object(firewall_adapters, "_default_gateways", return_value={"192.168.1.1"}), \
                 patch.object(netaudit, "detect_local_ip", return_value="192.168.1.2"):
                web_monitor.STATE["report"] = {"hosts": [
                    {"ip": "192.168.1.10", "services": {}, "findings": []}]}
                ids = {n["id"] for n in json.loads(self._req(client_mod, port, "GET", "/api/topology", cookie)[1])["topology"]["nodes"]}
                self.assertNotIn("192.168.1.55", ids)  # phone not yet scanned
                # A fresh scan discovers the phone:
                web_monitor.STATE["report"] = {"hosts": [
                    {"ip": "192.168.1.10", "services": {}, "findings": []},
                    {"ip": "192.168.1.55", "mac": "F4:83:E1:00:00:05", "services": {}, "findings": []}]}
                ids2 = {n["id"] for n in json.loads(self._req(client_mod, port, "GET", "/api/topology", cookie)[1])["topology"]["nodes"]}
                self.assertIn("192.168.1.55", ids2)  # now it shows up
        finally:
            web_monitor.STATE["report"] = old_report
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


class ModuleBugfixTests(unittest.TestCase):
    """R23: bugs found by a full-module read-through, each confirmed on live code first."""

    # --- W1: bare IPv6 must not be mistaken for an :port suffix -------------------
    def test_topology_clean_ip_handles_bare_ipv6(self):
        self.assertEqual(web_monitor._topology_clean_ip("2001:db8::1"), "2001:db8::1")
        self.assertEqual(web_monitor._topology_clean_ip("::1"), "::1")
        self.assertEqual(web_monitor._topology_clean_ip("fe80::1%eth0"), "fe80::1")
        self.assertEqual(web_monitor._topology_clean_ip("[::1]:6379"), "::1")
        self.assertEqual(web_monitor._topology_clean_ip("10.0.0.5:445"), "10.0.0.5")
        self.assertEqual(web_monitor._topology_clean_ip("2001:db8::a"), "2001:db8::a")
        self.assertIsNone(web_monitor._topology_clean_ip("not-an-ip"))

    def test_build_topology_keeps_ipv6_observed_edge(self):
        alerts = [{"source": "2001:db8::1", "rule_id": "X", "severity": "HIGH",
                   "evidence": {"destination": "2001:db8::2"}}]
        topo = web_monitor.build_topology({"hosts": []}, alerts, [], None)
        pairs = {(e["from"], e["to"]) for e in topo["edges"]}
        self.assertIn(("2001:db8::1", "2001:db8::2"), pairs)

    # --- E2 / F1: firewall subprocess must never crash the caller -----------------
    def test_apply_block_missing_binary_returns_structured_error(self):
        def boom(*a, **k):
            raise FileNotFoundError(2, "nft not found")
        with patch.object(firewall_adapters, "_platform_supported", return_value=True), \
             patch.object(firewall_adapters, "is_protected_address", return_value=False):
            res = firewall_adapters.apply_block("8.8.8.8", enforce=True, runner=boom)
        self.assertIsInstance(res, dict)
        self.assertFalse(res["enforced"])
        self.assertEqual(res["reason"], "command-error")

    def test_default_gateways_survives_decode_error(self):
        def boom(*a, **k):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte")
        old = (firewall_adapters._GATEWAYS, firewall_adapters._GATEWAYS_AT)
        try:
            firewall_adapters._GATEWAYS = None
            with patch.object(firewall_adapters.platform, "system", return_value="Linux"), \
                 patch.object(firewall_adapters.subprocess, "run", boom):
                self.assertIsInstance(firewall_adapters._default_gateways(), set)
        finally:
            firewall_adapters._GATEWAYS, firewall_adapters._GATEWAYS_AT = old

    # --- I1: telnet/FTP signature ports must be metadata-bearing ------------------
    def test_content_signature_ports_are_metadata_ports(self):
        needed = set()
        for rule in ids_signatures.SIGNATURES:
            if rule.get("pattern"):           # content rules need the payload bytes
                needed.update(rule["ports"])
        self.assertTrue(needed <= set(packet_capture.METADATA_PORTS),
                        f"signature ports not captured: {needed - set(packet_capture.METADATA_PORTS)}")

    def test_build_event_attaches_metadata_on_telnet_port(self):
        ev = packet_capture.build_event("10.0.0.1", "10.0.0.2", 23, 50000, "tcp", 1.0,
                                        raw=b"login: ")
        self.assertIn("metadata", ev)

    # --- N2: non-object history JSON is treated as empty, not a crash -------------
    def test_load_history_rejects_non_object_json(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "hist.json")
        for content in ("[]", "null", "42"):
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            self.assertEqual(netaudit.load_history(path), {})

    # --- N3: --min-severity must not change the exit code -------------------------
    def test_compute_exit_worst_uses_full_findings(self):
        hosts = [{"findings": [{"severity": "HIGH"}]}]
        self.assertEqual(netaudit.compute_exit_worst(hosts), "HIGH")
        # The filter would strip HIGH when min-severity is CRITICAL, which is exactly
        # why the exit code is computed before filtering.
        netaudit.filter_report_findings({"hosts": hosts}, "CRITICAL")
        self.assertEqual(hosts[0]["findings"], [])

    def test_compute_exit_worst_critical(self):
        self.assertEqual(netaudit.compute_exit_worst([{"findings": [{"severity": "CRITICAL"}]}]), "CRITICAL")
        self.assertIsNone(netaudit.compute_exit_worst([{"findings": [{"severity": "LOW"}]}]))

    # --- N4: anonymous-FTP probe closes its socket even when login fails ----------
    def test_check_ftp_anon_closes_socket_on_login_failure(self):
        made = []
        class FakeFTP:
            def __init__(self): self.closed = False
            def connect(self, *a, **k): pass
            def login(self, *a, **k): raise netaudit.ftplib.error_perm("530 denied")
            def quit(self): pass
            def close(self): self.closed = True
        def factory():
            f = FakeFTP(); made.append(f); return f
        with patch.object(netaudit.ftplib, "FTP", factory):
            netaudit.check_ftp_anon("1.2.3.4", 21, 1, lambda *a: None, [])
        self.assertTrue(made and made[0].closed)

    # --- A1: pre-release/build digits must not inflate the version core -----------
    def test_version_key_ignores_prerelease_digits(self):
        self.assertEqual(cve_database._version_key("1.0.0-rc1"), cve_database._version_key("1.0.0"))
        self.assertEqual(cve_database._version_key("1.0.0+build5"), (1, 0, 0))
        self.assertLess(cve_database._version_key("1.0.0"), cve_database._version_key("1.0.1"))
        self.assertEqual(advanced_audit._version_tuple("2.0.0-rc1"), (2, 0, 0))
        self.assertEqual(advanced_audit._version_tuple("v1.2.3"), (1, 2, 3))

    # --- A2: malformed OSV record (versions is a mapping) must not crash ----------
    def test_osv_to_advisory_versions_not_a_list(self):
        vuln = {"id": "GHSA-x", "summary": "s", "affected": [
            {"package": {"name": "p", "ecosystem": "PyPI"}, "versions": {"a": 1}, "ranges": []}]}
        rec = cve_database.osv_to_advisory(vuln)
        self.assertIsInstance(rec, dict)
        self.assertEqual(rec["versions"], [])

    # --- A3: a non-object OSV response body must not crash update_osv_query -------
    def test_update_osv_query_non_object_payload(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b"[]"   # valid JSON but a list, not an object
        tmp = tempfile.mkdtemp()
        with patch.object(cve_database.urllib.request, "urlopen", lambda *a, **k: Resp()):
            db = cve_database.update_osv_query(os.path.join(tmp, "db.json"), "somepkg", "PyPI")
        self.assertIsInstance(db, dict)

    # --- A6: a baseline record missing 'path' must be skipped, not KeyError -------
    def test_compare_file_baseline_skips_records_without_path(self):
        prev = [{"path": "/a", "sha256": "1"}, {"no_path": True}]
        curr = [{"path": "/a", "sha256": "2"}, "not-a-dict"]
        res = advanced_audit.compare_file_baseline(prev, curr)
        self.assertEqual(res["changed"], ["/a"])


class TrafficTests(TopologyApiTests):
    """New Live-Traffic feature: pure parsers, rate math, and the /api/traffic route."""

    DEV = ("Inter-|   Receive                                                |  Transmit\n"
           " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
           "    lo: 1000     10    0    0    0     0          0         0     1000     10    0    0    0     0       0          0\n"
           "  eth0: 5000000  4000  0    0    0     0          0         0   2000000  1500  0    0    0     0       0          0\n")

    def test_parse_proc_net_dev(self):
        import traffic_monitor as tm
        d = tm.parse_proc_net_dev(self.DEV)
        self.assertEqual(d["eth0"]["rx_bytes"], 5000000)
        self.assertEqual(d["eth0"]["tx_bytes"], 2000000)
        self.assertEqual(d["eth0"]["rx_packets"], 4000)
        self.assertIn("lo", d)
        self.assertEqual(tm.parse_proc_net_dev(""), {})

    def test_rates_and_reset_guard(self):
        import traffic_monitor as tm
        prev = {"eth0": {"rx_bytes": 1000000, "tx_bytes": 500000, "rx_packets": 1000, "tx_packets": 500}}
        curr = {"eth0": {"rx_bytes": 3000000, "tx_bytes": 1000000, "rx_packets": 3000, "tx_packets": 1000}}
        r = tm.rates(prev, curr, 2.0)
        self.assertEqual(r["rx_bps"], 1000000.0)
        self.assertEqual(r["tx_bps"], 250000.0)
        # counter reset (negative delta) must clamp to 0, not a bogus spike
        neg = tm.rates(curr, prev, 2.0)
        self.assertEqual(neg["rx_bps"], 0)
        # zero elapsed window yields zeros
        self.assertEqual(tm.rates(prev, curr, 0)["rx_bps"], 0)

    def test_parse_proc_net_sockets(self):
        import traffic_monitor as tm
        rows = ("  sl  local_address rem_address   st tx_queue\n"
                "   0: 0100007F:0035 00000000:0000 0A\n"
                "   1: 0100007F:ABCD 0200007F:0050 01\n"
                "   2: 0100007F:ABCE 0200007F:0050 01\n")
        self.assertEqual(tm.parse_proc_net_sockets(rows, {"01"}), 2)
        self.assertEqual(tm.parse_proc_net_sockets(rows, {"0A"}), 1)

    def test_parse_adapter_stats_csv_by_header(self):
        import traffic_monitor as tm
        csv = ('Name,ReceivedBytes,SentBytes,ReceivedPacketSent,SentPackets\n'
               '"Wi-Fi","12345","6789","100","200"\n"Ethernet","1","2","3","4"')
        d = tm.parse_adapter_stats_csv(csv)
        self.assertEqual(d["Wi-Fi"]["rx_bytes"], 12345)
        self.assertEqual(d["Wi-Fi"]["tx_packets"], 200)
        # reordered headers still map by name
        csv2 = 'Name,SentBytes,ReceivedBytes\n"X","9","8"'
        self.assertEqual(tm.parse_adapter_stats_csv(csv2)["X"], {"rx_bytes": 8, "tx_bytes": 9, "rx_packets": 0, "tx_packets": 0})

    def test_parse_adapter_stats_csv_wmi_columns(self):
        # Locks the new primary Windows source: Win32_PerfRawData_Tcpip_NetworkInterface
        # uses BytesReceivedPersec/BytesSentPersec/PacketsReceivedPersec/PacketsSentPersec
        # and enumerates every adapter (incl. Wi-Fi), not just one.
        import traffic_monitor as tm
        csv = ('"Name","BytesReceivedPersec","BytesSentPersec","PacketsReceivedPersec","PacketsSentPersec"\n'
               '"Broadcom 802.11n Network Adapter","2051239","14129184","8890","9289"\n'
               '"Realtek PCIe FE Family Controller","0","0","0","0"')
        d = tm.parse_adapter_stats_csv(csv)
        wifi = "Broadcom 802.11n Network Adapter"
        self.assertIn(wifi, d)
        self.assertEqual(d[wifi]["rx_bytes"], 2051239)
        self.assertEqual(d[wifi]["tx_bytes"], 14129184)
        self.assertEqual(d[wifi]["rx_packets"], 8890)
        self.assertEqual(d[wifi]["tx_packets"], 9289)
        # both adapters present, not just the first
        self.assertEqual(len(d), 2)

    # --- backend aggregation + HTTP route ---------------------------------------
    def _fake_snapshots(self):
        import traffic_monitor as tm
        seq = [
            {"interfaces": {"eth0": {"rx_bytes": 1000, "tx_bytes": 500, "rx_packets": 10, "tx_packets": 5}},
             "totals": tm.totals({"eth0": {"rx_bytes": 1000, "tx_bytes": 500, "rx_packets": 10, "tx_packets": 5}}),
             "connections": {"established": 3, "listen": 1, "udp": 2}, "source": "/proc/net/dev",
             "available": True, "captured_at": 1000.0},
            {"interfaces": {"eth0": {"rx_bytes": 3000, "tx_bytes": 1500, "rx_packets": 30, "tx_packets": 15}},
             "totals": tm.totals({"eth0": {"rx_bytes": 3000, "tx_bytes": 1500, "rx_packets": 30, "tx_packets": 15}}),
             "connections": {"established": 4, "listen": 1, "udp": 2}, "source": "/proc/net/dev",
             "available": True, "captured_at": 1002.0},
        ]
        it = iter(seq)
        return lambda: next(it)

    def test_build_traffic_point_computes_rate(self):
        from unittest.mock import patch
        import traffic_monitor as tm
        # reset module-level series so the test is order-independent
        with patch.object(web_monitor, "TRAFFIC", {"prev": None, "prev_time": None, "series": [], "hourly": {}, "analytics_cache": {"t": 0.0, "data": None}, "last_result": None, "saved_hour": None}), \
             patch.object(tm, "snapshot", self._fake_snapshots()):
            first = web_monitor.build_traffic_point()
            self.assertIsNone(first["current"])          # no baseline yet
            second = web_monitor.build_traffic_point()
            self.assertIsNotNone(second["current"])
            self.assertEqual(second["current"]["rx_bps"], 1000.0)   # (3000-1000)/2s
            self.assertEqual(second["current"]["tx_bps"], 500.0)
            self.assertIn("per_interface", second["current"])
            # packets-per-second must be present both aggregate and per-interface,
            # so the pps chart can respect the selected-interface scope.
            self.assertEqual(second["current"]["rx_pps"], 10.0)     # (30-10)/2s
            self.assertEqual(second["current"]["tx_pps"], 5.0)
            self.assertEqual(second["current"]["per_interface"]["eth0"]["rx_pps"], 10.0)
            self.assertEqual(second["current"]["per_interface"]["eth0"]["tx_pps"], 5.0)
            self.assertEqual(len(second["series"]), 1)
            # new panels: 24h heatmap + IDS analytics block are present
            self.assertEqual(len(second["heatmap"]), web_monitor.TRAFFIC_HOURS)
            self.assertIn("analytics", second)
            self.assertIn("protocols", second["analytics"])
            self.assertIn("top_talkers", second["analytics"])

    def test_build_traffic_point_series_is_bounded(self):
        from unittest.mock import patch
        import traffic_monitor as tm
        big = {"interfaces": {"eth0": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0}},
               "totals": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0},
               "connections": None, "source": "x", "available": True}
        t = [0.0]
        def snap():
            t[0] += 1.0
            d = dict(big); d["captured_at"] = t[0]; return d
        with patch.object(web_monitor, "TRAFFIC", {"prev": None, "prev_time": None, "series": [], "hourly": {}, "analytics_cache": {"t": 0.0, "data": None}, "last_result": None, "saved_hour": None}), \
             patch.object(web_monitor, "MAX_TRAFFIC_POINTS", 5), patch.object(tm, "snapshot", snap):
            for _ in range(10):
                out = web_monitor.build_traffic_point()
            self.assertLessEqual(len(out["series"]), 5)

    def test_api_traffic_route(self):
        from unittest.mock import patch
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/login", json.dumps({"password": "pw-for-topo"}),
                         {"Content-Type": "application/json"})
            r = conn.getresponse(); hdr = dict(r.getheaders()); r.read(); conn.close()
            cookie = hdr["Set-Cookie"].split(";")[0]
            with patch.object(web_monitor.traffic_monitor, "snapshot", self._fake_snapshots()):
                web_monitor.TRAFFIC.update({"prev": None, "prev_time": None, "series": [], "hourly": {}, "analytics_cache": {"t": 0.0, "data": None}, "last_result": None, "saved_hour": None})
                status, body = self._req(client_mod, port, "GET", "/api/traffic", cookie)
                self.assertEqual(status, 200)
                data = json.loads(body)
                for key in ("available", "source", "current", "series", "totals", "connections", "interfaces"):
                    self.assertIn(key, data)
                self.assertTrue(data["available"])
        finally:
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()

    def test_api_traffic_requires_auth(self):
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            status, _ = self._req(client_mod, port, "GET", "/api/traffic", "")
            self.assertIn(status, (401, 403))
        finally:
            server.shutdown(); server.server_close()
            for p in patches:
                p.stop()


    def test_build_traffic_point_busy_returns_cached_without_resampling(self):
        # While a sample is in flight (TRAFFIC_BUSY held), a concurrent poll must NOT
        # spawn another subprocess sample; it returns the last cached result. This is the
        # pile-up fix behind the WinError-10053 console spam.
        from unittest.mock import patch, Mock
        class BusyLock:
            def acquire(self, blocking=True): return False
            def release(self): pass
        with patch.object(web_monitor, "TRAFFIC", {"prev": None, "prev_time": None, "series": [],
                                                   "last_result": {"cached": True}}), \
             patch.object(web_monitor, "TRAFFIC_BUSY", BusyLock()), \
             patch.object(web_monitor.traffic_monitor, "snapshot", Mock(side_effect=AssertionError("resampled!"))):
            out = web_monitor.build_traffic_point()
        self.assertEqual(out, {"cached": True})

    def test_build_traffic_point_busy_no_cache_returns_empty(self):
        from unittest.mock import patch, Mock
        class BusyLock:
            def acquire(self, blocking=True): return False
            def release(self): pass
        with patch.object(web_monitor, "TRAFFIC", {"prev": None, "prev_time": None, "series": [], "hourly": {}, "analytics_cache": {"t": 0.0, "data": None}, "last_result": None, "saved_hour": None}), \
             patch.object(web_monitor, "TRAFFIC_BUSY", BusyLock()), \
             patch.object(web_monitor.traffic_monitor, "snapshot", Mock(side_effect=AssertionError("resampled!"))):
            out = web_monitor.build_traffic_point()
        self.assertFalse(out["available"])
        self.assertEqual(out["series"], [])


class TrafficAnalyticsTests(unittest.TestCase):
    def test_flow_analytics_maps_ports_and_ranks_talkers(self):
        import ids_engine
        eng = ids_engine.IDSEngine(mode="detect", window_seconds=60)
        base = 1000.0
        # src A hits TLS(443) x3, DNS(53) x1; src B hits an unmapped port(9999) x1
        ev = [
            {"timestamp": base, "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "dst_port": 443, "protocol": "tcp"},
            {"timestamp": base + 1, "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "dst_port": 443, "protocol": "tcp"},
            {"timestamp": base + 2, "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "udp"},
            {"timestamp": base + 3, "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "dst_port": 443, "protocol": "tcp"},
            {"timestamp": base + 4, "src_ip": "10.0.0.9", "dst_ip": "2.2.2.2", "dst_port": 9999, "protocol": "tcp"},
        ]
        for event in ev:
            eng.ingest(event)
        a = eng.flow_analytics()
        names = {p["name"]: p["count"] for p in a["protocols"]}
        self.assertEqual(names.get("TLS"), 3)
        self.assertEqual(names.get("DNS"), 1)
        self.assertEqual(names.get("port/9999"), 1)
        # top talker is the source with most flows, first
        self.assertEqual(a["top_talkers"][0]["ip"], "10.0.0.5")
        self.assertEqual(a["top_talkers"][0]["flows"], 4)
        self.assertEqual(a["top_talkers"][0]["destinations"], 2)
        self.assertTrue(a["active"])

    def test_flow_analytics_empty_without_events(self):
        import ids_engine
        eng = ids_engine.IDSEngine(mode="detect")
        a = eng.flow_analytics()
        self.assertEqual(a["protocols"], [])
        self.assertEqual(a["top_talkers"], [])
        self.assertFalse(a["active"])

    def test_alerts_timeline_buckets_counts(self):
        import tempfile, os
        import ids_storage
        path = os.path.join(tempfile.mkdtemp(), "ids.sqlite3")
        db = ids_storage.open_store(path, check_same_thread=False)
        try:
            t0 = 1_700_000_000.0
            for i in range(3):
                ids_storage.save_alert(db, {"id": "a%d" % i, "created": t0 + i,
                                            "severity": "HIGH", "rule_id": "R", "source": "1.1.1.1",
                                            "title": "x", "evidence": {}, "action": "alert",
                                            "confidence": "HIGH", "risk_score": 5, "status": "Needs Review"})
            # one alert 90s later -> falls in a different 60s bucket
            ids_storage.save_alert(db, {"id": "b", "created": t0 + 90, "severity": "HIGH",
                                        "rule_id": "R", "source": "1.1.1.1", "title": "x",
                                        "evidence": {}, "action": "alert", "confidence": "HIGH",
                                        "risk_score": 5, "status": "Needs Review"})
            tl = ids_storage.alerts_timeline(db, t0, t0 + 120, bucket_seconds=60)
            counts = [b["count"] for b in tl]
            self.assertEqual(sum(counts), 4)
            self.assertIn(3, counts)   # first minute bucket holds the three close alerts
            self.assertIn(1, counts)   # second bucket holds the +90s alert
            self.assertEqual(ids_storage.alerts_timeline(db, t0, t0, 60), [])
        finally:
            db.close()

    def test_traffic_hourly_accumulates_into_current_bucket(self):
        from unittest.mock import patch
        import traffic_monitor as tm
        seq = [
            {"interfaces": {"eth0": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0}},
             "totals": {"rx_bytes": 0, "tx_bytes": 0}, "connections": None, "source": "x",
             "available": True, "captured_at": 1_800_000_000.0},
            {"interfaces": {"eth0": {"rx_bytes": 5000, "tx_bytes": 2000, "rx_packets": 10, "tx_packets": 5}},
             "totals": {"rx_bytes": 5000, "tx_bytes": 2000}, "connections": None, "source": "x",
             "available": True, "captured_at": 1_800_000_010.0},
        ]
        idx = [0]
        def snap():
            d = seq[idx[0]]; idx[0] = min(idx[0] + 1, len(seq) - 1); return d
        fresh = {"prev": None, "prev_time": None, "series": [], "hourly": {},
                 "analytics_cache": {"t": 0.0, "data": None}, "last_result": None, "saved_hour": None}
        with patch.object(web_monitor, "TRAFFIC", fresh), \
             patch.object(tm, "snapshot", snap), \
             patch.object(web_monitor, "_save_traffic_hourly", lambda: None), \
             patch.object(web_monitor, "_traffic_analytics", lambda now: {"protocols": [], "top_talkers": []}):
            web_monitor.build_traffic_point()
            out = web_monitor.build_traffic_point()
        # 5000 bytes rx over 10s = 500 bps; accumulated into the hour bucket
        self.assertEqual(len(out["heatmap"]), web_monitor.TRAFFIC_HOURS)
        self.assertGreater(out["heatmap"][-1]["rx_bytes"], 0)


class DashboardBindUXTests(unittest.TestCase):
    def test_display_host_shows_lan_ip_when_all_interfaces(self):
        import web_monitor as wm
        self.assertEqual(wm._dashboard_display_host("0.0.0.0", "10.190.76.243"), "10.190.76.243")
        self.assertEqual(wm._dashboard_display_host("::", "10.190.76.243"), "10.190.76.243")

    def test_display_host_keeps_explicit_host(self):
        import web_monitor as wm
        self.assertEqual(wm._dashboard_display_host("127.0.0.1", "10.190.76.243"), "127.0.0.1")
        self.assertEqual(wm._dashboard_display_host("192.168.1.100", "x"), "192.168.1.100")

    def test_display_host_falls_back_when_no_detection(self):
        import web_monitor as wm
        self.assertEqual(wm._dashboard_display_host("0.0.0.0", None), "0.0.0.0")


class DashboardViewTests(unittest.TestCase):
    # Structural guards for two dashboard UX fixes (frontend has no JS runtime here,
    # so we assert the source encodes the correct, non-reversed behavior).
    def _html(self):
        return (Path(__file__).resolve().parent.parent / "web" / "index.html").read_text(encoding="utf-8")

    def test_gauge_arc_uses_top_sweep_flag(self):
        # The gauge arc must bulge upward (sweep-flag 1) to match the needle/labels
        # (0=left, max=right). sweep-flag 0 drew a bottom semicircle -> looked reversed.
        html = self._html()
        import re
        m = re.search(r"const arc = 'M ' \+ \(cx - r\)[^;]*A ' \+ r \+ ' ' \+ r \+ ' 0 0 (\d) '", html)
        self.assertIsNotNone(m, "gauge arc path literal not found")
        self.assertEqual(m.group(1), "1", "gauge arc must use sweep-flag 1 (top semicircle)")

    def test_select_tool_toggles_solo_for_non_network(self):
        html = self._html()
        self.assertIn("grid.classList.toggle('solo', sectionId !== 'networkSection')", html)

    def test_solo_css_hides_dashboard_and_widens_grid(self):
        html = self._html()
        self.assertIn(".grid.solo {", html)
        self.assertIn(".grid.solo #scanDashboard { display:none; }", html)

    def test_dashboard_section_has_targetable_id(self):
        html = self._html()
        self.assertIn('<section id="scanDashboard" class="panel">', html)


class DashboardJsSyntaxTests(unittest.TestCase):
    """Guard the dashboard's inline app script against syntax errors (e.g. a missing
    comma in the translations object) that would halt the whole script and silently
    break login/language/every handler. Skips when no JS parser is installed."""

    def _app_script(self):
        import re
        html = (Path(__file__).resolve().parent.parent / "web" / "index.html").read_text(encoding="utf-8")
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL)
        return max(scripts, key=len)

    def test_app_script_parses(self):
        try:
            import esprima
        except Exception:
            self.skipTest("esprima not installed")
        script = self._app_script()
        self.assertTrue(script.strip(), "app script should not be empty")
        esprima.parseScript(script)  # raises on any syntax error

    def test_translations_have_no_missing_comma_before_vmc(self):
        # The concrete regression: keys inserted after the mega-line holding topoLoading
        # must be comma-separated from the preceding entry.
        script = self._app_script()
        for line in script.splitlines():
            if "topoLoading:" in line and line.rstrip().endswith("'"):
                self.fail("translations line ends with a quote and no comma: would break the object literal")


class AuditLogTests(unittest.TestCase):
    """Append-only, hash-chained audit trail + scan-history deletion."""

    def _temp_audit_db(self):
        import tempfile as _tf
        from unittest.mock import patch
        d = _tf.mkdtemp()
        target = str(Path(d) / "audit.sqlite3")
        patcher = patch.object(web_monitor, "AUDIT_DB", target)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))

    def test_audit_chain_append_and_verify(self):
        self._temp_audit_db()
        web_monitor.append_audit("admin#abcd1234", "10.0.0.5", "Linux", "curl", "scan-start", "accepted", "1 host")
        web_monitor.append_audit("admin#ffff0000", "10.0.0.6", "Windows 10/11", "Chrome", "login", "success")
        result = web_monitor.read_audit()
        self.assertEqual(result["total"], 2)
        self.assertTrue(result["integrity"]["ok"])
        self.assertEqual(result["integrity"]["checked"], 2)
        # newest first
        self.assertEqual(result["entries"][0]["event"], "login")
        # tamper with a stored row -> chain must report breakage
        conn = web_monitor._open_audit_db()
        try:
            conn.execute("UPDATE audit_log SET event='EVIL' WHERE seq=1")
            conn.commit()
        finally:
            conn.close()
        self.assertFalse(web_monitor.verify_audit_chain()["ok"])

    def test_audit_event_captures_actor_ip_and_os(self):
        self._temp_audit_db()
        from unittest.mock import patch

        class FakeHandler:
            client_address = ("203.0.113.9", 5555)
            def __init__(self, ua, xff=None):
                self.headers = {"User-Agent": ua}
                if xff:
                    self.headers["X-Forwarded-For"] = xff
            def authenticated(self):
                return True

        with patch.object(web_monitor, "session_from_request", return_value="tok-abc-123"):
            web_monitor.audit_event(FakeHandler(
                "Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537.36"),
                "scan-start", result="accepted", detail="x")
            # behind a proxy: real client taken from X-Forwarded-For
            web_monitor.audit_event(FakeHandler(
                "curl/8.0", xff="198.51.100.7, 127.0.0.1"), "logout", result="success")
        data = web_monitor.read_audit()
        by_event = {e["event"]: e for e in data["entries"]}
        self.assertEqual(by_event["scan-start"]["ip"], "203.0.113.9")
        self.assertEqual(by_event["scan-start"]["os"], "Windows 10/11")
        self.assertEqual(by_event["scan-start"]["browser"], "Chrome")
        self.assertTrue(by_event["scan-start"]["actor"].startswith("admin#"))
        self.assertEqual(by_event["logout"]["ip"], "198.51.100.7")  # first XFF hop
        self.assertEqual(by_event["logout"]["browser"], "curl")
        self.assertTrue(data["integrity"]["ok"])

    def test_audit_never_raises_on_bad_target(self):
        from unittest.mock import patch
        with patch.object(web_monitor, "AUDIT_DB", str(Path(_TMP_STATE) / "no" / "such" / "a.sqlite3")):
            web_monitor.append_audit("a", "1.1.1.1", "Linux", "curl", "x", "success")  # must not raise
            self.assertTrue(web_monitor.verify_audit_chain()["ok"])  # graceful empty

    def test_delete_history_selected_and_all(self):
        from unittest.mock import patch
        import tempfile as _tf
        d = _tf.mkdtemp()
        entries = [{"id": "a", "created": "1", "target": "t", "scanned": 1, "hosts": 1,
                    "findings": 0, "options": {}, "report": {}},
                   {"id": "b", "created": "2", "target": "t", "scanned": 1, "hosts": 1,
                    "findings": 0, "options": {}, "report": {}},
                   {"id": "c", "created": "3", "target": "t", "scanned": 1, "hosts": 1,
                    "findings": 0, "options": {}, "report": {}}]
        old = list(web_monitor.HISTORY)
        with patch.object(web_monitor, "HISTORY_DB", str(Path(d) / "h.sqlite3")), \
             patch.object(web_monitor, "STATE_DIR", Path(d)):
            web_monitor.HISTORY[:] = entries
            self.assertEqual(web_monitor.delete_history(ids=["a"]), 1)
            self.assertEqual([e["id"] for e in web_monitor.HISTORY], ["b", "c"])
            self.assertEqual(web_monitor.delete_history(ids=["ghost"]), 0)
            self.assertEqual(web_monitor.delete_history(delete_all=True), 2)
            self.assertEqual(web_monitor.HISTORY, [])
        web_monitor.HISTORY[:] = old
        __import__("shutil").rmtree(d, ignore_errors=True)

    def test_api_audit_and_history_delete_routes(self):
        import http.client, threading, json as _json
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        tmp = tempfile.mkdtemp(); root = Path(tmp).resolve()
        patches = []
        for target, value in (("AUTH_FILE", root / "auth.json"),
                              ("STATE_DIR", root),
                              ("AUDIT_DB", str(root / "audit.sqlite3")),
                              ("HISTORY_DB", str(root / "h.sqlite3")),
                              ("SECURE_COOKIES", False)):
            pr = patch.object(web_monitor, target, value); pr.start(); patches.append(pr)
        web_monitor.write_auth_record("pw-for-audit")
        old_hist = list(web_monitor.HISTORY)
        web_monitor.HISTORY[:] = [{"id": "x", "created": "1", "target": "t", "scanned": 1,
                                   "hosts": 1, "findings": 0, "options": {}, "report": {"hosts": []}}]
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            def req(method, path, cookie=None, body=None, csrf=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                headers = {}
                if cookie: headers["Cookie"] = cookie
                data = None
                if body is not None:
                    data = _json.dumps(body); headers["Content-Type"] = "application/json"
                if csrf: headers["X-CSRF-Token"] = csrf
                c.request(method, path, data, headers)
                r = c.getresponse(); payload = r.read().decode(); c.close()
                return r.status, payload
            # /api/audit requires auth
            s, _ = req("GET", "/api/audit")
            self.assertEqual(s, 401)
            # login
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            c.request("POST", "/api/login", _json.dumps({"password": "pw-for-audit"}),
                      {"Content-Type": "application/json"})
            r = c.getresponse(); hdr = dict(r.getheaders()); r.read(); c.close()
            cookie = hdr["Set-Cookie"].split(";")[0]
            csrf = _json.loads(req("GET", "/api/me", cookie)[1])["csrf_token"]
            # audit now returns entries (login was recorded) + integrity
            s, body = req("GET", "/api/audit", cookie)
            self.assertEqual(s, 200)
            data = _json.loads(body)
            self.assertIn("entries", data); self.assertIn("integrity", data)
            self.assertTrue(data["integrity"]["ok"])
            self.assertTrue(any(e["event"] == "login" for e in data["entries"]))
            # history delete without CSRF -> 403
            s, _ = req("POST", "/api/history/delete", cookie, body={"ids": ["x"]})
            self.assertEqual(s, 403)
            # with CSRF -> deletes
            s, body = req("POST", "/api/history/delete", cookie, body={"ids": ["x"]}, csrf=csrf)
            self.assertEqual(s, 200)
            self.assertEqual(_json.loads(body)["deleted"], 1)
            self.assertEqual(web_monitor.HISTORY, [])
            # the deletion itself was recorded in the (non-deletable) audit trail
            s, body = req("GET", "/api/audit", cookie)
            self.assertTrue(any(e["event"] == "history-delete" for e in _json.loads(body)["entries"]))
        finally:
            server.shutdown(); server.server_close()
            web_monitor.HISTORY[:] = old_hist
            for pr in patches: pr.stop()
            __import__("shutil").rmtree(tmp, ignore_errors=True)



class NoAccidentalRedactionTests(unittest.TestCase):
    """The editing harness redacts `token = <call>` patterns; guard that no literal
    [REDACTED] ever leaked into web_monitor.py, which has no legitimate reason to
    contain that string (endpoint_audit's redaction regexes are separate)."""

    def test_web_monitor_has_no_redacted_placeholder(self):
        src = (Path(netaudit.__file__).resolve().parent / "web_monitor.py").read_text(encoding="utf-8")
        self.assertNotIn("[REDACTED]", src)


class IntegrationBugfixTests(unittest.TestCase):
    """Round 32 sweep: confirmed cross-module/integration bugs found by review."""

    def test_analyze_change_survives_dict_startup(self):
        # Linux collect_unix_startup returns startup as list of dicts; analyze_change
        # must not TypeError on sorted()/set().
        prev = {"endpoint": {"snapshot": {"startup": [{"type": "systemd-enabled", "target": "ssh"}],
                                          "services": [], "listeners": [], "processes": [],
                                          "scheduled_tasks": []}}}
        cur = {"endpoint": {"snapshot": {"startup": [{"type": "systemd-enabled", "target": "ssh"},
                                                     {"type": "systemd-enabled", "target": "evil"}],
                                         "services": [], "listeners": [], "processes": [],
                                         "scheduled_tasks": []}}}
        result = agent_service.analyze_change(prev, cur)   # must not raise
        changes = result["endpoint_changes"]
        self.assertIn("startup", changes)
        self.assertTrue(changes["startup"]["added"])
        self.assertEqual(result["status"], "Suspicious")

    def test_allowlist_normalizes_ipv6_zone_and_case(self):
        eng = ids_engine.IDSEngine(mode="detect", allowlist=["FE80::1%eth0", "10.0.0.5"])
        # capture normalizes src to 'fe80::1'; the raw-cased/zone allowlist must still match
        ev = {"timestamp": 1000, "src_ip": "fe80::1", "dst_ip": "10.0.0.9",
              "dst_port": 22, "protocol": "tcp"}
        self.assertEqual(eng.ingest(ev), [])
        # and an entry added via apply_rules is normalized too
        eng.apply_rules([{"rule_id": "NET-PORT-SWEEP", "enabled": True, "allowlist": ["ABCD::EF"]}])
        self.assertIn("abcd::ef", eng.allowlist)

    def test_per_source_deque_is_bounded(self):
        eng = ids_engine.IDSEngine(mode="detect", window_seconds=3600, threshold=100000)
        # same timestamp -> time-based trim never fires; the maxlen cap must.
        for _ in range(eng.max_events_per_source + 500):
            eng.ingest({"timestamp": 1000, "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2",
                        "dst_port": 80, "protocol": "tcp"})
        self.assertLessEqual(len(eng.sources["1.1.1.1"]), eng.max_events_per_source)

    def test_aggregate_rule_cooldown_collapses_across_ports(self):
        eng = ids_engine.IDSEngine(mode="detect", threshold=3, cooldown_seconds=1000,
                                   window_seconds=100)
        total = 0
        for i, port in enumerate(range(1000, 1012)):   # sweep one dst over 12 ports
            alerts = eng.ingest({"timestamp": 1000 + i, "src_ip": "9.9.9.9",
                                 "dst_ip": "8.8.8.8", "dst_port": port, "protocol": "tcp"})
            total += sum(1 for a in alerts if a["rule_id"] == "NET-PORT-SWEEP")
        # Without the port-independent dedupe this would be many; with cooldown it is 1.
        self.assertEqual(total, 1)

    def test_horizontal_scan_excludes_client_egress_ports(self):
        eng = ids_engine.IDSEngine(mode="detect", window_seconds=100)
        # ordinary browsing: one src -> many distinct dst on 443 must NOT alert
        for i in range(eng.window_seconds and 0 or 0, 20):
            pass
        for i, d in enumerate(range(1, 21)):
            alerts = eng.ingest({"timestamp": 1000 + i, "src_ip": "10.0.0.5",
                                 "dst_ip": "172.16.0.%d" % d, "dst_port": 443, "protocol": "tcp"})
            self.assertFalse(any(a["rule_id"] == "NET-HORIZONTAL-SCAN" for a in alerts))
        # worm spread on a server port (445) to many hosts MUST alert
        fired = False
        for i, d in enumerate(range(1, 21)):
            alerts = eng.ingest({"timestamp": 2000 + i, "src_ip": "10.0.0.6",
                                 "dst_ip": "192.0.2.%d" % d, "dst_port": 445, "protocol": "tcp"})
            fired = fired or any(a["rule_id"] == "NET-HORIZONTAL-SCAN" for a in alerts)
        self.assertTrue(fired)

    def test_handle_event_survives_malformed_and_honors_disabled_signature(self):
        agent = ids_agent.IDSAgent(database_path=str(Path(tempfile.mkdtemp()) / "a.sqlite3"))
        try:
            # malformed event (bad port) must not raise out of the scapy callback
            agent.handle_event({"timestamp": 1, "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2",
                                "dst_port": 0, "protocol": "tcp"})   # dst_port=0 invalid
            # a disabled signature rule must not fire
            agent.engine.apply_rules([{"rule_id": "SSH-LEGACY-PROTOCOL", "enabled": False}])
            ev = {"timestamp": 1000, "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2",
                  "dst_port": 9999, "protocol": "tcp",
                  "metadata": "SSH-1.99-Banner"}
            out = agent.handle_event(ev)
            self.assertFalse(any(a["rule_id"] == "SSH-LEGACY-PROTOCOL" for a in out))
        finally:
            agent.close()

    def test_endpoint_parse_ipv6_zone(self):
        # ss/netstat bracketed link-local with zone
        unix = "tcp  LISTEN  0  128  [fe80::1%eth0]:6379  *:*  users:((\"redis\",pid=7,fd=6))"
        got = endpoint_audit.parse_unix_listeners(unix)
        self.assertTrue(any(l["port"] == 6379 and l["address"] == "fe80::1" for l in got))
        lsof = ("COMMAND  PID USER   FD   TYPE  DEVICE  SIZE/OFF  NODE  NAME\n"
                "redis    114 u    6u  IPv6  0x1          0t0   TCP  [fe80::1%en0]:6379 (LISTEN)")
        got2 = endpoint_audit.parse_lsof_listeners(lsof)
        self.assertTrue(any(l["port"] == 6379 for l in got2))
        self.assertFalse(any(l["port"] == 1 for l in got2))   # no fabricated port 1

    def test_audit_chain_detects_browser_tamper(self):
        d = tempfile.mkdtemp()
        from unittest.mock import patch
        with patch.object(web_monitor, "AUDIT_DB", str(Path(d) / "a.sqlite3")):
            web_monitor.append_audit("admin#x", "1.2.3.4", "Linux", "Chrome", "login", "success")
            self.assertTrue(web_monitor.verify_audit_chain()["ok"])
            conn = web_monitor._open_audit_db()
            conn.execute("UPDATE audit_log SET browser='EVIL' WHERE seq=1"); conn.commit(); conn.close()
            self.assertFalse(web_monitor.verify_audit_chain()["ok"])

    def test_read_json_closes_connection_on_oversize(self):
        # build a handler-like object; read_json must set close_connection before raising
        class H(web_monitor.MonitorHandler):
            def __init__(self): pass
        h = H.__new__(H)
        h.headers = {"Content-Length": str(web_monitor.MAX_BODY_BYTES + 1)}
        self.assertRaises(web_monitor.I18nError, h.read_json)
        self.assertTrue(getattr(h, "close_connection", False))

    def test_resolve_target_rejects_empty(self):
        self.assertRaises(ValueError, netaudit.resolve_target, "")
        self.assertRaises(ValueError, netaudit.resolve_target, "   ")

    def test_version_tuple_more_than_four_components(self):
        # a 5-component version below a 5-component bound must match (was truncated at 4)
        rows = advanced_audit.match_cve_advisories(
            [{"product": "lib", "version": "1.2.3.4.5"}],
            [{"product": "lib", "below": "1.2.3.4.6", "cve": "CVE-X"}])
        self.assertTrue(any(r.get("cve") == "CVE-X" for r in rows))

    def test_ids_storage_list_rules_bad_json_and_save_alert_no_id(self):
        d = tempfile.mkdtemp()
        db = ids_storage.open_store(str(Path(d) / "s.sqlite3"))
        try:
            ids_storage.upsert_rule(db, {"rule_id": "R", "enabled": True, "action": "alert",
                                         "threshold": 5, "allowlist": ["1.1.1.1"]})
            db.execute("UPDATE ids_rules SET allowlist_json='not-json' WHERE rule_id='R'")
            db.commit()
            rules = ids_storage.list_rules(db)   # must not raise
            self.assertEqual(rules[0]["allowlist"], [])
            ids_storage.save_alert(db, {"severity": "HIGH", "rule_id": "R", "source": "1.1.1.1",
                                        "title": "t", "evidence": {}})   # no id -> generated
            self.assertEqual(len(ids_storage.list_alerts(db)), 1)
        finally:
            db.close()

    def test_gpg_untrusted_key_not_reported_valid(self):
        from unittest.mock import patch
        good_untrusted = ("gpg: Signature made ...\n"
                          "gpg: Good signature from \"Bob <b@x>\" [unknown]\n"
                          "gpg: WARNING: This key is not certified with a trusted signature!\n")
        with patch.object(signature_audit.shutil, "which", return_value="/usr/bin/gpg"), \
             patch.object(signature_audit.os.path, "isfile", return_value=True), \
             patch.object(signature_audit.subprocess, "run",
                          return_value=type("R", (), {"returncode": 0, "stderr": good_untrusted, "stdout": ""})()):
            res = signature_audit.verify_gpg_signature("/x")
        self.assertEqual(res["status"], "Untrusted")


class PackagingCompletenessTests(unittest.TestCase):
    """pip install only ships what py-modules lists; a module imported anywhere but
    missing there dies at runtime with ModuleNotFoundError (this shipped once for the
    traffic_monitor + vuln_* modules)."""

    def test_every_imported_local_module_is_packaged(self):
        import re
        root = Path(netaudit.__file__).resolve().parent
        local = {f.stem for f in root.glob("*.py")}
        text = (root / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r"py-modules\s*=\s*\[(.*?)\]", text, re.S)
        self.assertTrue(m, "py-modules list not found in pyproject.toml")
        listed = set(re.findall(r'"([A-Za-z0-9_]+)"', m.group(1)))
        imported = set()
        for f in root.glob("*.py"):
            for im in re.finditer(r"^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)",
                                  f.read_text(encoding="utf-8"), re.M):
                if im.group(1) in local:
                    imported.add(im.group(1))
        missing = imported - listed
        self.assertFalse(missing, "modules imported but missing from py-modules: %s" % sorted(missing))



if __name__ == "__main__":
    unittest.main()
