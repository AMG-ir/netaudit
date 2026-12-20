"""Regression tests for the --audit / OpenSSH / FTP-credential / agent fixes.

Each test pins down a behaviour that used to be wrong:
  * --audit reported the same port twice with different severities
  * --ignore was undone by --audit, and --audit --max-hosts 0 crashed after the scan
  * OpenSSH 6.x and older were missing from the known-weak table
  * the FTP default-credential check kept retrying a server that was down
  * the agent reported "Suspicious" on every run (PIDs differ) and crashed on big trees
"""
import contextlib
import ftplib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import advanced_audit
import agent_service
import endpoint_audit
import netaudit
import security_audit
import web_monitor

ROOT = Path(__file__).resolve().parents[1]


# ----------------------------------------------------------------- helpers
class BannerServer:
    """Accepts TCP connections on an ephemeral localhost port and sends a banner."""

    def __init__(self, banner=b"", port=0):
        self.banner = banner
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.banner:
                    conn.sendall(self.banner)
                conn.settimeout(0.3)
                try:
                    conn.recv(64)
                except OSError:
                    pass
            finally:
                conn.close()

    def close(self):
        # close() alone does not wake a thread blocked in accept() on Linux, so the
        # port would stay bound; shutdown() makes accept() fail and release it.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class FakeFtpServer:
    """A tiny FTP server whose behaviour can be scripted; counts connections."""

    def __init__(self, greeting=b"220 ready\r\n", accept=None, throttle=False):
        self.greeting, self.accept, self.throttle = greeting, accept, throttle
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(3)
        stream = conn.makefile("rwb")
        try:
            if self.greeting is None:
                return  # accept, then hang up at once
            stream.write(self.greeting)
            stream.flush()
            if not self.greeting.startswith(b"220"):
                return
            user = ""
            while True:
                line = stream.readline()
                if not line:
                    return
                command, _, argument = line.decode("latin-1").strip().partition(" ")
                command = command.upper()
                if command == "USER":
                    user = argument
                    reply = b"331 Password required\r\n"
                elif command == "PASS":
                    if self.throttle:
                        stream.write(b"421 Too many connections\r\n")
                        stream.flush()
                        return
                    ok = self.accept is not None and (user, argument) == self.accept
                    reply = b"230 Logged in\r\n" if ok else b"530 Login incorrect.\r\n"
                elif command == "QUIT":
                    return  # drop the connection without the usual 221 reply
                else:
                    reply = b"502 Not implemented\r\n"
                stream.write(reply)
                stream.flush()
        except OSError:
            pass
        finally:
            try:
                stream.close()
            finally:
                conn.close()

    def close(self):
        # close() alone does not wake a thread blocked in accept() on Linux, so the
        # port would stay bound; shutdown() makes accept() fail and release it.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def run_cli(*arguments):
    """Run the scanner CLI and return (exit code, parsed JSON report or None)."""
    with tempfile.TemporaryDirectory() as folder:
        output = os.path.join(folder, "report.json")
        process = subprocess.run(
            [sys.executable, str(ROOT / "netaudit.py"), "-y", "-q", "--skip-discovery",
             "-o", output, *arguments],
            capture_output=True, text=True, cwd=str(ROOT), timeout=120)
        report = None
        if os.path.exists(output):
            with open(output, encoding="utf-8") as handle:
                report = json.load(handle)
        return process.returncode, report, process.stdout + process.stderr


def findings_by_port(report):
    grouped = {}
    for host in report["hosts"]:
        for item in host["findings"]:
            grouped.setdefault(item["port"], []).append(item)
    return grouped


def port_is_free(port):
    probe = socket.socket()
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # a closed listener can linger in TIME_WAIT
    try:
        probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


# ----------------------------------------------------------------- 5, 6: --audit
class AuditDedupeAndIgnoreTests(unittest.TestCase):
    def scanner_finding(self, port):
        # shaped like the main scanner's findings: no "source" key
        return {"severity": "MEDIUM", "port": port, "title": "Suspicious port exposure", "evidence": "x",
                "fix": "x", "confidence": "LOW"}

    def test_scanner_verdict_wins_so_a_port_is_not_reported_twice(self):
        report = {"hosts": [{"ip": "10.0.0.5", "services": {4444: {}, 12345: {}},
                             "findings": [self.scanner_finding(4444), self.scanner_finding(12345)]}]}
        security_audit.audit_report(report)
        for port in (4444, 12345):
            with self.subTest(port=port):
                found = [f for f in report["hosts"][0]["findings"] if f["port"] == port]
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0]["severity"], "MEDIUM")  # the scanner's rating, not the audit's HIGH
        self.assertEqual(report["security_audit"]["finding_count"], 0)

    def test_audit_still_reports_ports_the_scanner_said_nothing_about(self):
        report = {"hosts": [{"ip": "10.0.0.5", "services": {5555: {}}, "findings": []}]}
        security_audit.audit_report(report)
        found = report["hosts"][0]["findings"]
        self.assertEqual([(f["port"], f["severity"]) for f in found], [(5555, "HIGH")])
        self.assertEqual(report["security_audit"]["severity_counts"]["HIGH"], 1)

    def test_telnet_gets_a_single_audit_finding(self):
        report = {"hosts": [{"ip": "10.0.0.5", "services": {23: {}}, "findings": []}]}
        security_audit.audit_report(report)
        found = [f for f in report["hosts"][0]["findings"] if f["port"] == 23]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["title"], "Telnet exposure")

    def test_change_detection_is_kept_even_when_the_scanner_flagged_the_port(self):
        report = {"hosts": [{"ip": "10.0.0.5", "services": {4444: {}, 80: {}},
                             "findings": [self.scanner_finding(4444)]}]}
        security_audit.audit_report(report, [{"ip": "10.0.0.5", "old_ports": [80]}])
        titles = {f["title"] for f in report["hosts"][0]["findings"] if f["port"] == 4444}
        self.assertEqual(titles, {"Suspicious port exposure", "Newly observed network service"})

    def test_ignored_ports_do_not_come_back_through_the_audit(self):
        report = {"hosts": [{"ip": "10.0.0.5", "services": {5555: {}, 4444: {}}, "findings": []}]}
        predicate = netaudit.ignore_predicate({5555}, {("10.0.0.5", 4444)})
        security_audit.audit_report(report, None, predicate)
        self.assertEqual([f for f in report["hosts"][0]["findings"] if f["port"] is not None], [])
        self.assertEqual(report["security_audit"]["severity_counts"]["HIGH"], 0)

    def test_ignore_predicate_matches_the_filter_rules(self):
        self.assertIsNone(netaudit.ignore_predicate(set(), set()))
        predicate = netaudit.ignore_predicate({80}, {("10.0.0.1", 22)})
        self.assertTrue(predicate("10.9.9.9", 80))
        self.assertTrue(predicate("10.0.0.1", 22))
        self.assertFalse(predicate("10.0.0.2", 22))

    @unittest.skipUnless(port_is_free(4444), "port 4444 is in use on this machine")
    def test_cli_audit_reports_the_suspicious_port_once_and_honours_ignore(self):
        # the port tables are keyed by number, so this test needs the real port 4444
        listener = BannerServer(port=4444)
        self.addCleanup(listener.close)

        code, report, _ = run_cli("127.0.0.1", "-p", "4444", "--audit")
        on_4444 = findings_by_port(report).get(4444, [])
        self.assertEqual(len(on_4444), 1, on_4444)
        self.assertEqual(on_4444[0]["severity"], "MEDIUM")

        code, report, _ = run_cli("127.0.0.1", "-p", "4444", "--audit", "--ignore", "4444")
        self.assertNotIn(4444, findings_by_port(report))
        self.assertEqual(code, 0)


# ----------------------------------------------------------------- 7: scope check
class AuditScopeTests(unittest.TestCase):
    def test_audit_with_unlimited_max_hosts_does_not_crash_after_the_scan(self):
        server = BannerServer()
        self.addCleanup(server.close)
        code, report, output = run_cli("127.0.0.1", "-p", str(server.port), "--audit", "--max-hosts", "0")
        self.assertNotIn("Traceback", output)
        self.assertIsNotNone(report)
        self.assertEqual(code, 0)

    def test_audit_scope_uses_the_scanners_own_host_count(self):
        # 127.0.0.0/30 is 4 addresses but only 2 scannable hosts. The scanner accepts
        # --max-hosts 2; the old post-scan check counted 4 and failed after scanning.
        server = BannerServer()
        self.addCleanup(server.close)
        code, report, output = run_cli("127.0.0.0/30", "-p", str(server.port), "--audit", "--max-hosts", "2")
        self.assertNotIn("Traceback", output)
        self.assertIsNotNone(report)

    def test_oversized_scope_is_rejected_before_any_scanning(self):
        code, report, output = run_cli("10.0.0.0/16", "--audit")
        self.assertNotEqual(code, 0)
        self.assertIsNone(report)
        self.assertIn("safety limit", output)

    def test_web_audit_scan_honours_ignore_and_runs_without_post_scan_scope_error(self):
        if not port_is_free(4444):
            self.skipTest("port 4444 is in use on this machine")
        listener = BannerServer(port=4444)
        self.addCleanup(listener.close)
        base = {"targets": "127.0.0.1", "profile": "quick", "ports": "4444", "skip_discovery": True,
                "audit": True, "timeout": 0.5, "retries": 0, "max_hosts": 1}
        report = web_monitor.run_scan(dict(base), "job-audit")
        self.assertEqual(len(findings_by_port(report).get(4444, [])), 1)
        report = web_monitor.run_scan({**base, "ignore": "4444"}, "job-audit-ignore")
        self.assertNotIn(4444, findings_by_port(report))


# ----------------------------------------------------------------- 8: OpenSSH
class OpenSshVersionTests(unittest.TestCase):
    def flagged(self, banner):
        found = []
        netaudit.check_version_flags(banner, lambda *args, **kwargs: found.append(args), 22)
        return bool(found)

    def test_known_weak_table_covers_7_2_and_everything_older(self):
        for version in ("4.3", "5.3p1", "6.0", "6.6.1", "6.9", "7.0", "7.1p2", "7.2p2"):
            with self.subTest(version=version):
                self.assertTrue(self.flagged(f"SSH-2.0-OpenSSH_{version}"))

    def test_newer_versions_are_not_in_the_known_weak_table(self):
        for version in ("7.3", "7.4", "7.9p1", "8.0", "8.9p1", "9.6", "10.0", "10.1p1"):
            with self.subTest(version=version):
                self.assertFalse(self.flagged(f"SSH-2.0-OpenSSH_{version}"))

    def test_each_banner_gets_exactly_one_openssh_finding_with_the_right_severity(self):
        expected = {  # version -> (number of findings, severity)
            "6.6.1": (1, "HIGH"), "7.2p2": (1, "HIGH"), "7.4": (1, "MEDIUM"),
            "7.9p1": (1, "MEDIUM"), "8.9p1": (0, None), "10.0": (0, None)}
        servers = {v: BannerServer(f"SSH-2.0-OpenSSH_{v}\r\n".encode()) for v in expected}
        for server in servers.values():
            self.addCleanup(server.close)
        ports = ",".join(str(s.port) for s in servers.values())
        _, report, _ = run_cli("127.0.0.1", "-p", ports)
        grouped = findings_by_port(report)
        for version, (count, severity) in expected.items():
            with self.subTest(version=version):
                found = [f for f in grouped.get(servers[version].port, []) if "OpenSSH" in f["title"]]
                self.assertEqual(len(found), count, found)
                if severity:
                    self.assertEqual(found[0]["severity"], severity)


# ----------------------------------------------------------------- 9: FTP credentials
class FtpDefaultCredentialTests(unittest.TestCase):
    def run_check(self, server_or_port):
        port = server_or_port.port if hasattr(server_or_port, "port") else server_or_port
        found = []
        netaudit.check_default_creds_ftp("127.0.0.1", port, 2, lambda *args, **kwargs: found.append(args))
        return found

    def start(self, **options):
        server = FakeFtpServer(**options)
        self.addCleanup(server.close)
        return server

    def test_unreachable_server_is_tried_once_not_once_per_credential(self):
        with patch.object(ftplib.FTP, "connect", autospec=True, side_effect=ConnectionRefusedError) as connect:
            self.assertEqual(self.run_check(1), [])
        self.assertEqual(connect.call_count, 1)

    def test_server_that_hangs_up_immediately_is_tried_once(self):
        server = self.start(greeting=None)
        self.assertEqual(self.run_check(server), [])
        self.assertEqual(server.connections, 1)

    def test_unusable_greeting_is_tried_once(self):
        server = self.start(greeting=b"421 Service not available\r\n")
        self.assertEqual(self.run_check(server), [])
        self.assertEqual(server.connections, 1)

    def test_rate_limited_login_stops_the_check(self):
        server = self.start(throttle=True)
        self.assertEqual(self.run_check(server), [])
        self.assertEqual(server.connections, 1)

    def test_rejected_credentials_move_on_to_the_next_pair(self):
        server = self.start()  # rejects everything with 530
        self.assertEqual(self.run_check(server), [])
        self.assertEqual(server.connections, len(netaudit.DEFAULT_CREDS))

    def test_accepted_credential_is_reported_even_if_the_server_drops_on_quit(self):
        server = self.start(accept=("admin", "password"))  # the second default pair
        found = self.run_check(server)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][0], "CRITICAL")
        self.assertIn("admin:password", found[0][2])
        self.assertEqual(server.connections, 2)


# ----------------------------------------------------------------- 10: agent noise
class ProcessComparisonTests(unittest.TestCase):
    HEADER = "    PID USER     COMMAND"

    def snapshot(self, processes, tasks=(), mode="not-collected"):
        return {"endpoint": {"snapshot": {"listeners": [], "processes": list(processes), "services": [],
                                          "startup": [], "scheduled_tasks": list(tasks),
                                          "process_arguments": mode}, "findings": []}, "files": []}

    def test_identity_ignores_pid_memory_and_session_number(self):
        identity = advanced_audit.process_identity
        self.assertEqual(identity("  101 root     systemd"), identity("  9999 root     systemd"))
        self.assertEqual(identity("  55 root     kworker/0:1-eve"), identity("  98 root  kworker/3:2-eve"))
        self.assertEqual(identity("  55 root     ksoftirqd/0"), identity("  98 root  ksoftirqd/3"))
        # kernel workers rename themselves, not just renumber (seen on a real machine)
        self.assertEqual(identity("  55 root  kworker/0:1-events"), identity("  98 root  kworker/u8:3-virtio_vsock"))
        self.assertEqual(identity("  55 root  kworker/R-rcu_gp"), identity("  98 root  kworker/1:0H-kblockd"))
        self.assertEqual(identity("  7 root  kworker/0:1-eve [kworker/0:1-events]"),
                         identity("  8 root  kworker/2:2-eve [kworker/2:2-writeback]"))
        self.assertEqual(identity('"chrome.exe","1234","Console","1","123,456 K"'),
                         identity('"chrome.exe","9999","Console","1","98,000 K"'))
        self.assertNotEqual(identity('"chrome.exe","1","Console","1","1 K"'),
                            identity('"chrome.exe","1","Services","0","1 K"'))
        self.assertNotEqual(identity("  1 root systemd"), identity("  1 alice systemd"))
        self.assertIsNone(identity(self.HEADER))
        self.assertIsNone(identity(""))

    def test_same_programs_with_different_pids_is_stable(self):
        before = self.snapshot([self.HEADER, "  1 root systemd", "  42 alice bash", " 500 alice ps"])
        after = self.snapshot([self.HEADER, "  1 root systemd", " 977 alice bash", "1203 alice ps"])
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Stable")
        self.assertEqual(result["endpoint_changes"], {})

    def test_kernel_worker_churn_does_not_make_the_system_suspicious(self):
        before = self.snapshot([self.HEADER, "  1 root systemd", " 11 root kworker/0:1-events",
                                " 12 root kworker/u8:3-writeback"])
        after = self.snapshot([self.HEADER, "  1 root systemd", " 31 root kworker/0:2-virtio_vsock",
                               " 32 root kworker/u8:7-events_unbound"])
        self.assertEqual(agent_service.analyze_change(before, after)["status"], "Stable")

    def test_missing_inventory_tools_are_a_note_not_a_threat(self):
        coverage = {"severity": "INFO", "port": None, "title": "Endpoint inventory incomplete",
                    "evidence": "No ss/netstat command available", "category": "coverage"}
        before = self.snapshot([self.HEADER, "  1 root systemd"])
        after = self.snapshot([self.HEADER, "  1 root systemd"])
        after["endpoint"]["findings"] = [coverage]
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Stable")
        self.assertEqual(result["confidence"], "MEDIUM")  # not HIGH: the inventory is incomplete
        self.assertIn("No ss/netstat command available", " ".join(result["notes"]))
        self.assertEqual(result["indicators"], [coverage])  # still visible to the reader
        clean = agent_service.analyze_change(before, self.snapshot([self.HEADER, "  1 root systemd"]))
        self.assertEqual((clean["status"], clean["confidence"]), ("Stable", "HIGH"))

    def test_a_real_indicator_still_makes_the_status_suspicious(self):
        indicator = {"severity": "HIGH", "port": 4444, "title": "Endpoint indicator", "category": "endpoint-indicator"}
        coverage = {"severity": "INFO", "port": None, "title": "gap", "category": "coverage", "evidence": "x"}
        before = self.snapshot([self.HEADER, "  1 root systemd"])
        after = self.snapshot([self.HEADER, "  1 root systemd"])
        after["endpoint"]["findings"] = [coverage, indicator]
        self.assertEqual(agent_service.analyze_change(before, after)["status"], "Suspicious")

    def test_a_new_program_is_still_recorded(self):
        # A brand-new process is recorded (still detected), but on its own it is
        # low-signal churn on a live OS -> "Review", not "Suspicious". A new LISTENER or
        # SERVICE (see other tests) is what escalates to Suspicious.
        before = self.snapshot([self.HEADER, "  1 root systemd", "  42 alice bash"])
        after = self.snapshot([self.HEADER, "  1 root systemd", " 977 alice bash", "1300 alice nc"])
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Review")
        self.assertEqual(result["endpoint_changes"]["processes"], {"added": ["alice nc"], "removed": []})

    def test_a_program_that_stopped_is_reported(self):
        before = self.snapshot([self.HEADER, "  1 root systemd", "  42 root auditd"])
        after = self.snapshot([self.HEADER, "  1 root systemd"])
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["endpoint_changes"]["processes"]["removed"], ["root auditd"])

    def test_scheduled_task_next_run_time_is_not_a_change(self):
        task = '"\\\\Microsoft\\\\Windows\\\\Defrag\\\\ScheduledDefrag","{when}","{state}"'
        before = self.snapshot([], [task.format(when="11/20/2026 1:00:00 AM", state="Ready")])
        after = self.snapshot([], [task.format(when="11/27/2026 1:00:00 AM", state="Running")])
        self.assertEqual(agent_service.analyze_change(before, after)["status"], "Stable")
        added = self.snapshot([], [task.format(when="x", state="Ready"),
                                   '"\\\\Evil","11/27/2026 1:00:00 AM","Ready"'])
        result = agent_service.analyze_change(before, added)
        self.assertEqual(result["status"], "Suspicious")
        self.assertEqual(result["endpoint_changes"]["scheduled_tasks"]["added"], ["\\\\Evil"])

    def test_other_sections_are_still_compared_exactly(self):
        before = self.snapshot([self.HEADER, "  1 root systemd"])
        after = self.snapshot([self.HEADER, "  1 root systemd"])
        after["endpoint"]["snapshot"]["listeners"] = [{"port": 4444}]
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Suspicious")
        self.assertIn("listeners", result["endpoint_changes"])

    def test_process_lists_are_not_compared_across_collection_modes(self):
        before = self.snapshot(["  1 root systemd /sbin/init"], mode="redacted")
        after = self.snapshot([self.HEADER, "  1 root systemd"], mode="not-collected")
        result = agent_service.analyze_change(before, after)
        self.assertEqual(result["status"], "Stable")
        self.assertEqual(len(result["notes"]), 1)

    def test_old_baselines_without_the_mode_marker_are_handled(self):
        old = self.snapshot(["  1 root systemd"])
        del old["endpoint"]["snapshot"]["process_arguments"]
        result = agent_service.analyze_change(old, self.snapshot([self.HEADER, "  1 root systemd"]))
        self.assertEqual(result["status"], "Stable")


# ----------------------------------------------------------------- 11: file limits
class FileSnapshotLimitTests(unittest.TestCase):
    def make_files(self, folder, count):
        for index in range(count):
            (Path(folder) / f"f{index:04d}.txt").write_text(str(index))

    def test_hitting_the_limit_truncates_instead_of_raising(self):
        with tempfile.TemporaryDirectory() as folder:
            self.make_files(folder, 12)
            info = {}
            records = advanced_audit.snapshot_files([folder], max_files=5, info=info)
            self.assertEqual(len(records), 5)
            self.assertEqual(info, {"max_files": 5, "hashed": 5, "truncated": True})
            again = advanced_audit.snapshot_files([folder], max_files=5)
            self.assertEqual([r["path"] for r in records], [r["path"] for r in again])  # stable order
            self.assertEqual([Path(r["path"]).name for r in records],
                             [f"f{i:04d}.txt" for i in range(5)])

    def test_exactly_at_the_limit_is_not_reported_as_truncated(self):
        with tempfile.TemporaryDirectory() as folder:
            self.make_files(folder, 5)
            info = {}
            self.assertEqual(len(advanced_audit.snapshot_files([folder], max_files=5, info=info)), 5)
            self.assertFalse(info["truncated"])

    def test_missing_paths_and_special_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            self.make_files(folder, 2)
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(folder, "pipe"))  # reading it would block forever
            records = advanced_audit.snapshot_files([folder, os.path.join(folder, "nope")], max_files=10)
            self.assertEqual(len(records), 2)

    def test_the_limit_applies_across_all_paths(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            self.make_files(first, 3)
            self.make_files(second, 3)
            info = {}
            records = advanced_audit.snapshot_files([first, second], max_files=4, info=info)
            self.assertEqual(len(records), 4)
            self.assertTrue(info["truncated"])

    def test_agent_snapshot_warns_when_the_default_limit_is_hit(self):
        stub = {"snapshot": {"collection_warnings": []}, "findings": []}
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(endpoint_audit, "audit_local_endpoint", return_value=stub):
            self.make_files(folder, 5001)
            result = agent_service.snapshot([folder])
        self.assertEqual(len(result["files"]), 5000)
        self.assertTrue(result["file_scan"]["truncated"])
        self.assertIn("5000 files", " ".join(result["endpoint"]["snapshot"]["collection_warnings"]))

    def test_daemon_survives_a_failed_cycle(self):
        agent_service.STOP.clear()
        self.addCleanup(agent_service.STOP.clear)
        calls = []

        def fake_run_once(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("disk full")
            agent_service.STOP.set()

        errors = io.StringIO()
        with patch.object(agent_service, "run_once", side_effect=fake_run_once), \
                patch.object(agent_service.signal, "signal"), contextlib.redirect_stderr(errors):
            agent_service.run_daemon("unused.json", 0.01)
        self.assertEqual(len(calls), 2)
        self.assertIn("disk full", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
