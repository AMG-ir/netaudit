import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import netaudit
import security_audit
import endpoint_audit
import advanced_audit
import agent_service
import signature_audit
import local_network_audit
import cve_database
import ids_engine
import ids_storage
import firewall_adapters
import packet_capture
import ids_agent
import ids_signatures
import web_monitor


class PortParsingTests(unittest.TestCase):
    def test_common_ports_are_sorted_and_unique(self):
        ports = netaudit.parse_ports("common")

        self.assertEqual(ports, sorted(set(ports)))
        self.assertIn(22, ports)
        self.assertIn(443, ports)

    def test_all_ports_cover_the_valid_range(self):
        ports = netaudit.parse_ports("all")

        self.assertEqual(len(ports), 65535)
        self.assertEqual(ports[0], 1)
        self.assertEqual(ports[-1], 65535)

    def test_custom_ports_and_ranges_are_deduplicated(self):
        self.assertEqual(
            netaudit.parse_ports("80, 443, 80, 100-102"),
            [80, 100, 101, 102, 443],
        )

    def test_invalid_port_specs_raise_a_clear_error(self):
        invalid_specs = ["", "80,", "1-2-3", "1024-1", "0", "65536", "http"]

        for spec in invalid_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(netaudit.PortSpecError):
                    netaudit.parse_ports(spec)

    def test_probe_retries_timeouts_but_caps_the_retry_count(self):
        with patch.object(netaudit, "_probe_once", side_effect=["timeout", "timeout", "timeout", "open"]) as probe_once:
            result = netaudit.probe("192.168.1.10", 443, 0.1, retries=20)

        self.assertEqual(result, "open")
        self.assertEqual(probe_once.call_count, netaudit.MAX_PROBE_RETRIES + 1)

    def test_worker_count_is_bounded_by_workload_and_protocol(self):
        self.assertEqual(netaudit._worker_count(200, 3), 3)
        self.assertEqual(netaudit._worker_count(2000, 1000), netaudit.MAX_SCAN_THREADS)
        self.assertEqual(netaudit._worker_count(2000, 1000, udp=True), 50)

    def test_dns_udp_response_gets_protocol_evidence(self):
        response = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"

        evidence = netaudit.describe_udp_response(53, response)

        self.assertIn("DNS response", evidence)

    def test_ntp_udp_response_gets_protocol_evidence(self):
        response = b"\x1c" + (b"\x00" * 47)

        evidence = netaudit.describe_udp_response(123, response)

        self.assertIn("NTP response", evidence)

    def test_dns_probe_uses_a_fresh_transaction_id(self):
        payload, transaction_id = netaudit.build_udp_probe(53)

        self.assertEqual(payload[:2], transaction_id)
        self.assertEqual(len(transaction_id), 2)

    def test_udp_results_distinguish_filtered_from_closed(self):
        with patch.object(netaudit, "udp_probe_detail",
                          side_effect=[(None, "no answer"), (False, "unreachable")]):
            results = netaudit.scan_udp_results("192.168.1.10", [53, 123], 0.1, 2)

        self.assertEqual(results[53]["state"], "filtered")
        self.assertEqual(results[123]["state"], "closed")

    def test_layered_discovery_falls_back_to_icmp(self):
        with patch.object(netaudit, "probe", return_value=None), \
             patch.object(netaudit, "icmp_alive", return_value=True):
            alive, evidence = netaudit.discover_host("192.168.1.10", 0.1, discovery="hybrid")

        self.assertTrue(alive)
        self.assertEqual(evidence, ["icmp:reply"])


class IgnoreParsingTests(unittest.TestCase):
    def test_global_and_host_specific_rules_are_separated(self):
        global_ports, host_ports = netaudit.parse_ignore_spec("22, 80,192.168.1.10:443")

        self.assertEqual(global_ports, {22, 80})
        self.assertEqual(host_ports, {("192.168.1.10", 443)})

    def test_invalid_ignore_rules_raise_a_clear_error(self):
        for spec in ["70000", "192.168.1.10:0", "not-an-ip:443"]:
            with self.subTest(spec=spec):
                with self.assertRaises(netaudit.IgnoreSpecError):
                    netaudit.parse_ignore_spec(spec)

    def test_ignore_filter_keeps_findings_without_a_port(self):
        findings = [
            {"port": 22, "severity": "MEDIUM"},
            {"port": 443, "severity": "LOW"},
            {"port": None, "severity": "MEDIUM"},
        ]

        filtered = netaudit.apply_ignore_filter(
            findings,
            "192.168.1.10",
            {22},
            {("192.168.1.10", 443)},
        )

        self.assertEqual(filtered, [{"port": None, "severity": "MEDIUM"}])


class TargetParsingTests(unittest.TestCase):
    def test_network_count_excludes_network_and_broadcast(self):
        resolved = netaudit.resolve_target("192.168.1.0/29")

        self.assertEqual(netaudit.target_host_count(resolved), 6)
        self.assertEqual(
            netaudit.expand_target(resolved),
            [
                "192.168.1.1",
                "192.168.1.2",
                "192.168.1.3",
                "192.168.1.4",
                "192.168.1.5",
                "192.168.1.6",
            ],
        )

    def test_large_target_is_rejected_before_expansion(self):
        with self.assertRaises(netaudit.TargetTooLargeError):
            netaudit.parse_targets("10.0.0.0/8", max_hosts=4096)

    def test_ipv6_targets_are_resolved_and_expanded(self):
        resolved = netaudit.resolve_target("2001:db8::/126")

        self.assertEqual(netaudit.target_host_count(resolved), 3)
        self.assertEqual(
            netaudit.expand_target(resolved),
            ["2001:db8::1", "2001:db8::2", "2001:db8::3"],
        )


class HistoryTests(unittest.TestCase):
    def test_history_diff_reports_new_closed_and_missing_hosts(self):
        previous = {
            "192.168.1.0/24": {
                "192.168.1.10": {"ports": [22, 80], "down": False},
                "192.168.1.20": {"ports": [443], "down": False},
            }
        }
        report = {
            "hosts": [
                {"ip": "192.168.1.10", "services": {22: {}, 443: {}}},
                {"ip": "192.168.1.30", "services": {80: {}}},
            ]
        }

        changes = netaudit.diff_against_history(report, previous, "192.168.1.0/24")

        self.assertIn(
            {
                "ip": "192.168.1.10",
                "new_ports": [443],
                "closed_ports": [80],
                "old_ports": [22, 80],
                "first_seen": False,
                "host_down": False,
                "back_online": False,
            },
            changes,
        )
        self.assertIn(
            {
                "ip": "192.168.1.20",
                "new_ports": [],
                "closed_ports": [],
                "old_ports": [],
                "first_seen": False,
                "host_down": True,
                "back_online": False,
            },
            changes,
        )
        self.assertIn(
            {
                "ip": "192.168.1.30",
                "new_ports": [80],
                "closed_ports": [],
                "old_ports": [],
                "first_seen": True,
                "host_down": False,
                "back_online": False,
            },
            changes,
        )

    def test_history_update_marks_missing_hosts_down(self):
        history = {
            "scope": {
                "10.0.0.1": {"ports": [22], "down": False},
                "10.0.0.2": {"ports": [80], "down": False},
            }
        }
        report = {
            "started": "2026-12-10 12:00:00",
            "hosts": [{"ip": "10.0.0.1", "services": {443: {}}}],
        }

        updated = netaudit.update_history(history, report, "scope")

        self.assertEqual(updated["scope"]["10.0.0.1"]["ports"], [443])
        self.assertFalse(updated["scope"]["10.0.0.1"]["down"])
        self.assertTrue(updated["scope"]["10.0.0.2"]["down"])


class ConfigTests(unittest.TestCase):
    def test_config_allowlist_rejects_safety_sensitive_keys(self):
        config = {
            "ports": "80,443",
            "threads": 20,
            "retries": 2,
            "yes": True,
            "targets": ["10.0.0.0/24"],
            "install_cron": "0 * * * *",
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")

            loaded = netaudit.load_validated_config(str(path))

        self.assertEqual(loaded, {"ports": "80,443", "threads": 20, "retries": 2})

    def test_deep_profile_enables_thorough_non_credential_checks(self):
        args = type("Args", (), {
            "profile": "deep",
            "ports": "common",
            "timeout": 0.8,
            "retries": 1,
            "threads": 200,
            "udp": False,
            "check_shares": False,
            "check_upnp": False,
            "fingerprint_os": False,
            "mac_lookup": False,
        })()

        with patch.object(netaudit.sys, "argv", ["netaudit", "--profile", "deep"]):
            netaudit.apply_scan_profile(args)

        self.assertEqual(args.ports, "all")
        self.assertEqual(args.retries, 2)
        self.assertTrue(args.udp)
        self.assertTrue(args.check_shares)
        self.assertTrue(args.check_upnp)
        self.assertTrue(args.fingerprint_os)
        self.assertTrue(args.mac_lookup)


class ServiceDetectionTests(unittest.TestCase):
    def test_http_over_tls_has_high_confidence(self):
        service = netaudit.classify_service(
            8443, "", tls_detected=True, http_detected=True, http_over_tls=True
        )

        self.assertEqual(service["service"], "https")
        self.assertEqual(service["confidence"], "HIGH")
        self.assertIn("TLS handshake", service["evidence"])

    def test_open_unknown_port_without_protocol_evidence_is_low_confidence(self):
        service = netaudit.classify_service(49152, "")

        self.assertEqual(service["service"], "unknown")
        self.assertEqual(service["confidence"], "LOW")

    def test_protocol_signature_overrides_port_guess(self):
        service = netaudit.classify_service(6379, "-NOAUTH Authentication required")

        self.assertEqual(service["service"], "redis")
        self.assertEqual(service["confidence"], "HIGH")

    def test_service_metadata_extracts_product_and_version(self):
        service = netaudit.classify_service(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")

        self.assertEqual(service["product"], "OpenSSH")
        self.assertEqual(service["version"], "9.6p1")
        self.assertEqual(service["method"], "ssh-banner")

    def test_additional_protocol_signatures_are_high_confidence(self):
        for port, banner, expected in (
            (1883, "MQTT CONNACK response", "mqtt"),
            (5432, "PostgreSQL SSL negotiation response (S)", "postgres"),
            (5672, "AMQP protocol response", "amqp"),
        ):
            with self.subTest(port=port):
                service = netaudit.classify_service(port, banner)
                self.assertEqual(service["service"], expected)
                self.assertEqual(service["confidence"], "HIGH")

    def test_backdoor_port_finding_is_explicitly_low_confidence(self):
        with patch.object(netaudit, "grab_banner", return_value=""), \
             patch.object(netaudit, "probe_service_signature", return_value=""), \
             patch.object(netaudit, "port_speaks_tls", return_value=False):
            _, findings, _ = netaudit.analyze_host("192.168.1.10", [4444], 0.1)

        suspicious = next(finding for finding in findings if finding["port"] == 4444)
        self.assertEqual(suspicious["confidence"], "LOW")
        self.assertIn("no malware identification", suspicious["evidence"])


class ReportTests(unittest.TestCase):
    def test_html_report_escapes_network_derived_values(self):
        report = {
            "target": "10.0.0.1<&",
            "started": "2026-12-10 12:00:00",
            "scanned": 1,
            "hosts": [
                {
                    "ip": "10.0.0.1<&",
                    "services": {},
                    "findings": [],
                }
            ],
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            netaudit.build_html_map(report, str(path))
            html = path.read_text(encoding="utf-8")

        self.assertIn("10.0.0.1&lt;&amp;", html)
        self.assertNotIn("10.0.0.1<&", html)

    def test_minimum_severity_filter_keeps_only_important_findings(self):
        report = {
            "hosts": [{
                "ip": "10.0.0.1",
                "services": {80: {"service": "http"}},
                "findings": [
                    {"severity": "HIGH", "port": 80, "title": "high", "fix": "fix"},
                    {"severity": "LOW", "port": 80, "title": "low", "fix": "fix"},
                ],
            }]
        }

        netaudit.filter_report_findings(report, "MEDIUM")

        self.assertEqual([finding["severity"] for finding in report["hosts"][0]["findings"]], ["HIGH"])

    def test_csv_report_contains_normalized_finding_rows(self):
        report = {
            "hosts": [{
                "ip": "10.0.0.1",
                "services": {80: {"service": "http"}},
                "findings": [{
                    "severity": "HIGH", "port": 80, "title": "Missing header",
                    "evidence": "HTTP response", "fix": "Add header",
                }],
            }]
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            netaudit.build_csv_report(report, str(path))
            csv_text = path.read_text(encoding="utf-8-sig")

        self.assertIn("host,port,service,severity,confidence,title,evidence,fix", csv_text)
        self.assertIn("10.0.0.1,80,http,HIGH,MEDIUM,Missing header,HTTP response,Add header", csv_text)

    def test_sarif_report_contains_rules_and_results(self):
        report = {
            "hosts": [{
                "ip": "10.0.0.1",
                "services": {6379: {"service": "redis"}},
                "findings": [{
                    "severity": "CRITICAL", "port": 6379, "title": "Open Redis",
                    "evidence": "+PONG", "fix": "Enable authentication",
                }],
            }]
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.sarif"
            netaudit.build_sarif_report(report, str(path))
            sarif = json.loads(path.read_text(encoding="utf-8"))

        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][0]["properties"]["confidence"], "MEDIUM")


class WebMonitorTests(unittest.TestCase):
    def test_first_run_bootstraps_random_temporary_password_and_requires_change(self):
        with tempfile.TemporaryDirectory() as directory:
            auth_path = Path(directory) / "auth.json"
            with patch.object(web_monitor, "AUTH_FILE", auth_path):
                temporary_password = web_monitor.ensure_default_web_password()
                # No fixed/known default: the bootstrapped password must be
                # randomly generated, not a guessable constant like "1234".
                self.assertIsInstance(temporary_password, str)
                self.assertGreaterEqual(len(temporary_password), 8)
                self.assertTrue(web_monitor.verify_web_password(temporary_password))
                self.assertFalse(web_monitor.verify_web_password("1234"))
                self.assertTrue(web_monitor.auth_requires_change())
                # A second call must NOT bootstrap again (auth file already exists).
                self.assertIsNone(web_monitor.ensure_default_web_password())
                web_monitor.change_web_password(temporary_password, "new-secure-password")
                self.assertTrue(web_monitor.verify_web_password("new-secure-password"))
                self.assertFalse(web_monitor.auth_requires_change())

    def test_must_change_password_is_enforced_server_side(self):
        # Reproduces the exact gap found in review: must_change_password was
        # returned in API payloads but never actually checked in
        # require_auth(), so a session could reach every route regardless.
        with tempfile.TemporaryDirectory() as directory:
            auth_path = Path(directory) / "auth.json"
            with patch.object(web_monitor, "AUTH_FILE", auth_path):
                web_monitor.ensure_default_web_password()
                self.assertTrue(web_monitor.auth_requires_change())

                token = "test-token"
                with web_monitor.SESSION_LOCK:
                    web_monitor.SESSIONS[token] = {
                        "created": time.time(), "csrf": "csrf-token", "role": "admin",
                    }

                class FakeRequest:
                    def __init__(self, cookie_token, csrf_token=None):
                        self.headers = {"Cookie": f"{web_monitor.SESSION_COOKIE}={cookie_token}"}
                        if csrf_token is not None:
                            self.headers["X-CSRF-Token"] = csrf_token
                        self.sent = None

                    def authenticated(self):
                        return web_monitor.session_from_request(self) is not None

                    def send_json(self, payload, status=200, headers=None):
                        self.sent = (status, payload)

                handler = FakeRequest(token)
                allowed = web_monitor.MonitorHandler.require_auth(handler)
                self.assertFalse(allowed)
                self.assertEqual(handler.sent[0], 403)
                self.assertTrue(handler.sent[1]["must_change_password"])

                # The one route allowed to proceed despite a pending change
                # (matching CSRF token supplied so that check isn't what's
                # being exercised here - only the must_change bypass is).
                handler2 = FakeRequest(token, csrf_token="csrf-token")
                allowed2 = web_monitor.MonitorHandler.require_auth(
                    handler2, write=True, role="admin", allow_pending_change=True)
                self.assertTrue(allowed2)

                with web_monitor.SESSION_LOCK:
                    web_monitor.SESSIONS.pop(token, None)

    def test_deep_web_profile_enables_extended_checks(self):
        defaults = web_monitor.profile_defaults("deep")

        self.assertEqual(defaults["ports"], "all")
        self.assertTrue(defaults["udp"])
        self.assertTrue(defaults["check_shares"])
        self.assertEqual(defaults["retries"], 2)

    def test_web_target_parser_accepts_spaces_and_commas(self):
        self.assertEqual(
            web_monitor.parse_targets("10.0.0.1, 10.0.0.2\n192.168.1.0/24"),
            ["10.0.0.1", "10.0.0.2", "192.168.1.0/24"],
        )

    def test_vmware_banner_precedes_generic_version_memcached_match(self):
        service = netaudit.classify_service(
            902,
            "220 VMware Authentication Daemon Version 1.10: SSL Required",
        )

        self.assertEqual(service["service"], "vmware-auth")
        self.assertEqual(service["confidence"], "HIGH")

    def test_web_scan_validation_rejects_oversized_targets(self):
        with self.assertRaises(ValueError):
            web_monitor.validate_scan_options({"targets": "1" * 4097})

    def test_web_scan_validation_accepts_bounded_options(self):
        web_monitor.validate_scan_options({
            "targets": "192.168.1.0/24", "profile": "deep", "timeout": 1.0,
            "retries": 2, "threads": 300, "max_hosts": 4096,
            "udp": True, "check_shares": True,
        })

    def test_web_risk_score_weights_severity_and_confidence(self):
        # Weighted (severity+confidence) and saturating (not a raw count).
        high = web_monitor.enrich_risk({"hosts": [{"findings": [
            {"severity": "HIGH", "confidence": "HIGH"}]}]})
        low = web_monitor.enrich_risk({"hosts": [{"findings": [
            {"severity": "LOW", "confidence": "LOW"}]}]})
        self.assertGreater(high["risk_score"], low["risk_score"])
        ten = web_monitor.enrich_risk({"hosts": [{"findings": [
            {"severity": "LOW", "confidence": "LOW"} for _ in range(10)]}]})["risk_score"]
        twenty = web_monitor.enrich_risk({"hosts": [{"findings": [
            {"severity": "LOW", "confidence": "LOW"} for _ in range(20)]}]})["risk_score"]
        # Doubling the number of findings adds far less than double the score -> not a
        # linear count of suspicious ports.
        self.assertLess(twenty, ten * 2)
        self.assertLess(twenty, 100)


class SecurityAuditTests(unittest.TestCase):
    def test_scope_is_bounded_and_rejects_large_networks(self):
        with self.assertRaises(ValueError):
            security_audit.validate_scope(["192.168.0.0/16"], max_hosts=4096)

    def test_scope_accepts_literal_ip_and_hostname(self):
        scope = security_audit.validate_scope(["192.168.1.10", "router.local"], max_hosts=10)

        self.assertEqual(scope["estimated_hosts"], 2)

    def test_audit_marks_backdoor_associated_and_management_ports(self):
        report = {"hosts": [{
            "ip": "192.168.1.20",
            "services": {4444: {"service": "unknown"}, 3389: {"service": "rdp"}},
            "findings": [],
        }]}

        security_audit.audit_report(report)
        titles = {item["title"] for item in report["hosts"][0]["findings"]}

        self.assertIn("Common remote-control port", titles)
        self.assertIn("Management service exposed", titles)
        self.assertFalse(report["security_audit"]["exploitation"])

    def test_audit_marks_new_port_from_history(self):
        report = {"hosts": [{
            "ip": "192.168.1.20",
            "services": {8080: {"service": "http"}},
            "findings": [],
        }]}

        security_audit.audit_report(report, [{"ip": "192.168.1.20", "old_ports": [80]}])

        self.assertIn("Newly observed network service",
                      {item["title"] for item in report["hosts"][0]["findings"]})

    def test_netstat_parser_is_read_only_and_extracts_listeners(self):
        sample = "  TCP    0.0.0.0:4444       0.0.0.0:0       LISTENING       1234\n"

        listeners = security_audit.parse_netstat_listeners(sample)

        self.assertEqual(listeners, [{"address": "0.0.0.0", "port": 4444, "pid": 1234}])

    def test_unix_listener_parser_is_non_destructive(self):
        sample = "LISTEN 0 128 0.0.0.0:31337 0.0.0.0:* users:(('x',pid=9,fd=3))"

        listeners = endpoint_audit.parse_unix_listeners(sample)

        self.assertEqual(listeners[0]["port"], 31337)

    def test_endpoint_analysis_marks_indicator_without_claiming_detection(self):
        result = endpoint_audit.analyze_snapshot({
            "listeners": [{"address": "0.0.0.0", "port": 4444, "pid": 10}],
            "collection_warnings": [],
        })

        self.assertEqual(result[0]["confidence"], "MEDIUM")
        self.assertEqual(result[0]["category"], "endpoint-indicator")


class AdvancedAuditTests(unittest.TestCase):
    def test_file_baseline_detects_added_removed_and_changed(self):
        old = [{"path": "a", "sha256": "1"}, {"path": "b", "sha256": "2"}]
        new = [{"path": "a", "sha256": "3"}, {"path": "c", "sha256": "4"}]

        self.assertEqual(advanced_audit.compare_file_baseline(old, new), {
            "added": ["c"], "removed": ["b"], "changed": ["a"]
        })

    def test_cve_matching_is_conservative_and_uses_supplied_database(self):
        matches = advanced_audit.match_cve_advisories(
            [{"product": "OpenSSH", "version": "7.2"}],
            [{"product": "openssh", "below": "8.0", "cve": "CVE-TEST-1"}],
        )

        self.assertEqual(matches[0]["cve"], "CVE-TEST-1")

    def test_dns_and_arp_anomalies_are_evidence_not_exploitation(self):
        dns = advanced_audit.analyze_dns_observations(
            [{"resolver": "10.0.0.1"}, {"resolver": "10.0.0.99"}], ["10.0.0.1"]
        )
        arp = advanced_audit.analyze_arp_dhcp_observations(
            [{"ip": "10.0.0.5", "mac": "aa:bb"}], [], ["11:22"]
        )

        self.assertTrue(dns["anomaly"])
        self.assertEqual(arp["unknown_macs"], ["aa:bb"])


class AgentServiceTests(unittest.TestCase):
    def test_agent_baseline_round_trip_and_initial_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            baseline = {"last_snapshot": None}
            agent_service.save_baseline(path, baseline)
            loaded = agent_service.load_baseline(path)
            self.assertIsNone(loaded["last_snapshot"])

            result = agent_service.analyze_change({}, {"endpoint": {"findings": []}, "files": []})
            self.assertEqual(result["status"], "Stable")

    def test_agent_change_status_flags_new_listener_and_file(self):
        previous = {"endpoint": {"snapshot": {"listeners": [], "processes": [], "services": [], "startup": [], "scheduled_tasks": []}}, "files": [{"path": "a", "sha256": "1"}]}
        current = {"endpoint": {"snapshot": {"listeners": [{"port": 4444}], "processes": [], "services": [], "startup": [], "scheduled_tasks": []}, "findings": [{"title": "indicator"}]}, "files": [{"path": "a", "sha256": "2"}]}

        result = agent_service.analyze_change(previous, current)

        self.assertEqual(result["status"], "Suspicious")
        self.assertEqual(result["file_changes"]["changed"], ["a"])


class RemainingAuditTests(unittest.TestCase):
    def test_signature_backend_is_read_only_and_returns_status(self):
        with patch.object(signature_audit, "verify_windows_signature", return_value={"status": "Valid"}):
            result = signature_audit.verify_signature("example.exe")
        self.assertIn("status", result)

    def test_local_network_parser_extracts_dns_arp_and_dhcp(self):
        with patch.object(local_network_audit, "platform") as platform_mock, \
             patch.object(local_network_audit, "command", side_effect=[
                 "DNS Servers . . . . . . : 192.168.1.1", "192.168.1.20 dev eth0 lladdr aa:bb:cc:dd:ee:ff", ""]):
            platform_mock.system.return_value = "Linux"
            result = local_network_audit.collect_local_network()
        self.assertEqual(result["dns"][0]["resolver"], "192.168.1.1")
        self.assertEqual(result["arp"][0]["mac"], "aa:bb:cc:dd:ee:ff")

    def test_cve_database_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cve.json"
            cve_database.save_database(path, {"schema": 1, "advisories": []})
            self.assertEqual(cve_database.load_database(path)["schema"], 1)


class IDSEngineTests(unittest.TestCase):
    def test_detect_mode_reports_suspicious_port_without_blocking(self):
        engine = ids_engine.IDSEngine(mode="detect")
        alerts = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                "dst_port": 4444, "protocol": "tcp"})
        self.assertEqual(alerts[0]["rule_id"], "NET-SUSPICIOUS-PORT")
        self.assertEqual(alerts[0]["action"], "alert-only")

    def test_port_sweep_is_correlated_and_temporary_block_is_reversible(self):
        enforcer = ids_engine.MemoryEnforcer()
        engine = ids_engine.IDSEngine(mode="temporary-block", threshold=3, enforcer=enforcer)
        for port in (80, 81, 82):
            alerts = engine.ingest({"timestamp": 10, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                    "dst_port": port, "protocol": "tcp"})
        self.assertTrue(any(item["rule_id"] == "NET-PORT-SWEEP" for item in alerts))
        self.assertIn("10.0.0.5", enforcer.blocks)
        self.assertTrue(engine.rollback("10.0.0.5"))
        self.assertNotIn("10.0.0.5", enforcer.blocks)

    def test_allowlisted_source_is_ignored(self):
        engine = ids_engine.IDSEngine(allowlist=["10.0.0.5"])
        self.assertEqual(engine.ingest({"timestamp": 1, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
                                         "dst_port": 4444, "protocol": "tcp"}), [])

    def test_duplicate_alerts_are_suppressed_and_have_risk_score(self):
        engine = ids_engine.IDSEngine(mode="detect", cooldown_seconds=30)
        event = {"timestamp": 1, "src_ip": "10.0.0.6", "dst_ip": "10.0.0.1", "dst_port": 4444, "protocol": "tcp"}
        first = engine.ingest(event)
        second = engine.ingest(event)
        self.assertTrue(first)
        self.assertEqual(second, [])
        self.assertIn("risk_score", first[0])

    def test_periodic_connections_create_beaconing_indicator(self):
        engine = ids_engine.IDSEngine(mode="detect", cooldown_seconds=1)
        result = []
        for timestamp in (1, 8, 15, 22, 29, 36, 43, 50):
            result = engine.ingest({"timestamp": timestamp, "src_ip": "10.0.0.7", "dst_ip": "10.0.0.9",
                                    "dst_port": 443, "protocol": "tcp"})
        self.assertTrue(any(item["rule_id"] == "NET-BEACONING" for item in result))

    def test_dns_tunnel_indicator_is_low_confidence(self):
        engine = ids_engine.IDSEngine(mode="detect")
        result = engine.ingest({"timestamp": 1, "src_ip": "10.0.0.8", "dst_ip": "10.0.0.53",
                                "dst_port": 53, "protocol": "udp", "metadata": "x" * 200})
        alert = next(item for item in result if item["rule_id"] == "DNS-TUNNEL-INDICATOR")
        self.assertEqual(alert["confidence"], "LOW")


class IDSIntegrationTests(unittest.TestCase):
    def test_alert_storage_and_rule_storage_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            db = ids_storage.open_store(Path(directory) / "ids.sqlite3")
            try:
                ids_storage.upsert_rule(db, {"rule_id": "X", "enabled": True, "action": "alert", "threshold": 3})
                alert = {"id": "a", "created": 1, "severity": "HIGH", "rule_id": "X", "source": "test", "title": "x", "evidence": {}, "action": "alert-only"}
                ids_storage.save_alert(db, alert)
                self.assertEqual(ids_storage.list_rules(db)[0]["rule_id"], "X")
                self.assertEqual(ids_storage.list_alerts(db)[0]["id"], "a")
            finally:
                db.close()

    def test_firewall_defaults_to_dry_run(self):
        result = firewall_adapters.apply_block("192.0.2.1")
        self.assertFalse(result["enforced"])

    def test_firewall_refuses_to_block_protected_addresses(self):
        # Self-protection guard added in review: never block loopback or this
        # host's own detected IP, even with enforce=True, so a false positive
        # can't cut the machine off from its own network.
        result = firewall_adapters.apply_block("127.0.0.1", enforce=True)
        self.assertFalse(result["enforced"])
        self.assertEqual(result["reason"], "protected-address")

    def test_firewall_enforcer_unblock_actually_removes_the_rule(self):
        # Reproduces the exact gap found in review: unblock() used to be
        # hardcoded to `return False` unconditionally, so a block could never
        # be programmatically reversed. This drives a fake nft to prove a
        # real insert -> lookup handle -> delete round trip now works.
        address = "198.51.100.7"
        calls = []

        class FakeNft:
            def __call__(self, command, **kwargs):
                calls.append(command)

                class Result:
                    pass
                result = Result()
                if command[:2] == ["nft", "insert"]:
                    result.returncode = 0
                    result.stdout = ""
                    result.stderr = ""
                elif command[:3] == ["nft", "-a", "list"]:
                    result.returncode = 0
                    result.stdout = (
                        f'ip saddr {address} drop comment "NetAudit-IDS-Temporary" # handle 42\n'
                    )
                    result.stderr = ""
                elif command[:2] == ["nft", "delete"]:
                    result.returncode = 0
                    result.stdout = ""
                    result.stderr = ""
                else:
                    result.returncode = 1
                    result.stdout = ""
                    result.stderr = "unexpected command"
                return result

        enforcer = firewall_adapters.FirewallEnforcer(enforce=True, runner=FakeNft())
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            self.assertTrue(enforcer.block(address, ttl=300))
            # The handle lookup must have happened automatically after block().
            self.assertIn(address, enforcer._active)
            self.assertEqual(enforcer._active[address]["handle"], "42")

            self.assertTrue(enforcer.unblock(address))
            self.assertNotIn(address, enforcer._active)
            # The delete command must reference the handle found above, not a
            # guess - deleting by content match could remove an unrelated rule.
            delete_calls = [c for c in calls if c[:2] == ["nft", "delete"]]
            self.assertEqual(delete_calls, [["nft", "delete", "rule", "inet", "filter",
                                              "input", "handle", "42"]])

    def test_firewall_enforcer_block_expires_automatically_after_ttl(self):
        # Reproduces the exact gap found in review: nothing ever called
        # unblock() after a block's TTL elapsed, so "temporary" blocks were
        # actually permanent in real (non-Memory) operation.
        address = "198.51.100.9"
        unblocked = threading.Event()

        class FakeNft:
            def __call__(self, command, **kwargs):
                class Result:
                    returncode = 0
                    stdout = ""
                    stderr = ""
                if command[:3] == ["nft", "-a", "list"]:
                    Result.stdout = f'ip saddr {address} drop comment "NetAudit-IDS-Temporary" # handle 7\n'
                if command[:2] == ["nft", "delete"]:
                    unblocked.set()
                return Result()

        enforcer = firewall_adapters.FirewallEnforcer(enforce=True, runner=FakeNft())
        with patch("firewall_adapters.platform.system", return_value="Linux"):
            self.assertTrue(enforcer.block(address, ttl=0.05))
            self.assertTrue(unblocked.wait(timeout=2),
                             "block was not automatically removed after its TTL")
            self.assertNotIn(address, enforcer._active)

    def test_packet_capture_has_explicit_dependency_gate(self):
        self.assertIsInstance(packet_capture.scapy_available(), bool)

    def test_agent_persists_engine_alerts_to_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            with ids_agent.IDSAgent(Path(directory) / "ids.sqlite3", mode="detect") as agent:
                alerts = agent.handle_event({"timestamp": 1, "src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "dst_port": 4444, "protocol": "tcp"})
                self.assertTrue(alerts)
                self.assertEqual(agent.summary()["alerts"], 1)

    def test_protocol_signatures_are_bounded_and_non_executing(self):
        self.assertEqual(ids_signatures.inspect_metadata({"dst_port": 53, "metadata": "x" * 200})[0]["rule_id"], "DNS-LONG-QUERY")


if __name__ == "__main__":
    unittest.main()
