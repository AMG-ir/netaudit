"""Regression tests for the dashboard / agent hardening.

Each test pins down one way an authenticated dashboard user (or a local user
on the machine) could previously read or write things they should not.
"""
import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import agent_service
import endpoint_audit
import web_monitor

UI_PAYLOAD = {
    "targets": "127.0.0.1", "profile": "quick", "ports": "4444", "timeout": 0.5, "retries": 0,
    "min_severity": "INFO", "udp": False, "check_shares": False, "check_upnp": False,
    "fingerprint_os": False, "mac_lookup": False, "check_default_creds": False,
    "history": False, "skip_discovery": True, "audit": False, "threads": 200,
    "max_hosts": 4096, "udp_ports": "53",
}


class ScanOptionTests(unittest.TestCase):
    def test_the_options_the_dashboard_sends_are_accepted(self):
        web_monitor.validate_scan_options(dict(UI_PAYLOAD))

    def test_internal_options_cannot_be_set_through_the_api(self):
        for key, value in (("history_file", "/tmp/x.json"), ("auto_install_tools", True),
                           ("something_else", 1)):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "Unknown scan option"):
                    web_monitor.validate_scan_options({**UI_PAYLOAD, key: value})

    def test_sanitize_drops_unknown_keys_and_nones(self):
        cleaned = web_monitor.sanitize_scan_options(
            {"targets": "10.0.0.1", "history_file": "/x", "auto_install_tools": True, "ports": None})
        self.assertEqual(cleaned, {"targets": "10.0.0.1"})

    def test_host_cap_cannot_be_disabled(self):
        with self.assertRaises(ValueError):
            web_monitor.validate_scan_options({**UI_PAYLOAD, "max_hosts": 0})

    def test_min_severity_is_validated(self):
        with self.assertRaises(ValueError):
            web_monitor.validate_scan_options({**UI_PAYLOAD, "min_severity": "bogus"})


class FrontendAndHeaderTests(unittest.TestCase):
    def test_csp_has_no_unsafe_inline_for_scripts(self):
        policy = web_monitor.build_csp("abc123")
        script_src = [part for part in policy.split("; ") if part.startswith("script-src")][0]
        self.assertEqual(script_src, "script-src 'self' 'nonce-abc123'")
        for directive in ("object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"):
            self.assertIn(directive, policy)

    def test_page_has_no_inline_event_handlers(self):
        html = (Path(web_monitor.WEB_ROOT) / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html))
        self.assertNotIn("javascript:", html)
        self.assertEqual(html.count("<script"), 1)
        self.assertIn('<script nonce="__CSP_NONCE__">', html)

    def test_session_cookie_secure_flag_follows_setting(self):
        with patch.object(web_monitor, "SECURE_COOKIES", False):
            cookie = web_monitor.session_cookie("tok", 60)
            self.assertNotIn("Secure", cookie)
            self.assertIn("HttpOnly", cookie)
        with patch.object(web_monitor, "SECURE_COOKIES", True):
            cookie = web_monitor.session_cookie("tok", 60)
            self.assertIn("Secure", cookie)
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Strict", cookie)


class PathRestrictionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        patcher = patch.object(web_monitor, "WEB_DATA_DIR", self.root / "web-data")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_baseline_must_be_a_plain_file_name(self):
        for bad in ("/tmp/x.json", "../x.json", "sub/x.json", "x.txt", ".hidden.json",
                    "..\\x.json", "a" * 80 + ".json", "", 5, ["x.json"]):
            if bad == "":
                continue  # empty means "use the default name"
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    web_monitor.resolve_baseline_path(bad)

    def test_baseline_lands_inside_the_data_directory(self):
        for name in (None, "", "custom.json"):
            path = Path(web_monitor.resolve_baseline_path(name))
            self.assertEqual(path.parent, self.root / "web-data")
        self.assertEqual(Path(web_monitor.resolve_baseline_path(None)).name,
                         web_monitor.DEFAULT_AGENT_BASELINE)

    def test_integrity_paths_are_disabled_without_roots(self):
        with patch.object(web_monitor, "INTEGRITY_ROOTS", []):
            self.assertEqual(web_monitor.resolve_integrity_paths([]), [])
            with self.assertRaisesRegex(ValueError, "disabled"):
                web_monitor.resolve_integrity_paths([str(self.root / "a.txt")])

    def test_integrity_paths_must_stay_inside_roots(self):
        allowed = self.root / "allowed"
        outside = self.root / "outside"
        allowed.mkdir()
        outside.mkdir()
        (allowed / "ok.txt").write_text("x")
        (outside / "secret.txt").write_text("y")
        try:
            os.symlink(outside / "secret.txt", allowed / "link.txt")
            can_link = True
        except (OSError, NotImplementedError):
            can_link = False
        with patch.object(web_monitor, "INTEGRITY_ROOTS", [str(allowed)]):
            self.assertEqual(web_monitor.resolve_integrity_paths([str(allowed / "ok.txt")]),
                             [str((allowed / "ok.txt").resolve())])
            rejected = [str(outside / "secret.txt"),
                        str(allowed / ".." / "outside" / "secret.txt"),
                        str(self.root / "allowed-evil" / "x"),  # shares a name prefix
                        "relative/path.txt"]
            if can_link:
                rejected.append(str(allowed / "link.txt"))  # symlink pointing out of the root
            for item in rejected:
                with self.subTest(path=item):
                    with self.assertRaises(ValueError):
                        web_monitor.resolve_integrity_paths([item])
            with self.assertRaises(ValueError):
                web_monitor.resolve_integrity_paths([str(allowed / "ok.txt")] * 11)


class DashboardApiTests(unittest.TestCase):
    """Drives the real HTTP handler to prove the restrictions hold end to end."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        for target, value in (("AUTH_FILE", root / "auth.json"), ("WEB_DATA_DIR", root / "web-data"),
                              ("CVE_CACHE_FILE", root / "web-data" / "cve.json"),
                              ("INTEGRITY_ROOTS", []), ("SECURE_COOKIES", False)):
            patcher = patch.object(web_monitor, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = root
        web_monitor.write_auth_record("correct-horse-battery")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        status, headers, body = self.request("POST", "/api/login", {"password": "correct-horse-battery"})
        self.assertEqual(status, 200)
        self.cookie = headers["Set-Cookie"].split(";")[0]
        self.csrf = json.loads(body)["csrf_token"]

    def request(self, method, path, payload=None, authed=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=20)
        headers = {"Content-Type": "application/json"}
        if authed:
            headers["Cookie"] = self.cookie
            headers["X-CSRF-Token"] = self.csrf
        connection.request(method, path, json.dumps(payload) if payload is not None else None, headers)
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        result = (response.status, dict(response.getheaders()), body)
        connection.close()
        return result

    def post(self, path, payload):
        status, headers, body = self.request("POST", path, payload, authed=True)
        return status, json.loads(body or "{}")

    def test_scan_endpoint_rejects_internal_options(self):
        status, body = self.post("/api/scan", {**UI_PAYLOAD, "history": True,
                                               "history_file": str(self.root / "pwn.json")})
        self.assertEqual(status, 400)
        self.assertIn("Unknown scan option", body["error"])
        self.assertFalse((self.root / "pwn.json").exists())

    def test_agent_snapshot_cannot_write_outside_the_data_directory(self):
        target = self.root / "pwn.json"
        with patch.object(web_monitor.agent_service, "run_once", return_value={"ok": True}) as run_once:
            status, _ = self.post("/api/agent/snapshot", {"baseline": str(target), "paths": []})
            self.assertEqual(status, 400)
            run_once.assert_not_called()
            status, _ = self.post("/api/agent/snapshot", {"baseline": "ok.json", "paths": []})
            self.assertEqual(status, 200)
            self.assertEqual(Path(run_once.call_args[0][0]).parent, self.root / "web-data")

    def test_integrity_paths_are_refused_until_a_root_is_configured(self):
        secret = self.root / "secret.txt"
        secret.write_text("x")
        status, body = self.post("/api/endpoint-audit", {"integrity_paths": [str(secret)]})
        self.assertEqual(status, 400)
        self.assertIn("disabled", body["error"])
        with patch.object(web_monitor, "INTEGRITY_ROOTS", [str(self.root / "elsewhere")]):
            status, body = self.post("/api/endpoint-audit", {"integrity_paths": [str(secret)]})
            self.assertEqual(status, 400)
            self.assertIn("outside", body["error"])

    def test_cve_cache_location_cannot_be_chosen(self):
        with patch.object(web_monitor.cve_database, "update_osv") as update_osv:
            status, body = self.post("/api/cve/update", {"package": "requests",
                                                         "database": str(self.root / "x.json")})
            self.assertEqual(status, 400)
            update_osv.assert_not_called()

    def test_security_headers_and_nonce_on_the_page(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        policy = headers["Content-Security-Policy"]
        nonce = re.search(r"'nonce-([^']+)'", policy).group(1)
        self.assertIn(f'<script nonce="{nonce}">', body)
        self.assertNotIn("__CSP_NONCE__", body)
        self.assertNotIn("unsafe-inline", policy.split("style-src")[1].split(";")[1])

    def test_login_cookie_gets_secure_flag_when_enabled(self):
        with patch.object(web_monitor, "SECURE_COOKIES", True):
            status, headers, _ = self.request("POST", "/api/login", {"password": "correct-horse-battery"})
        self.assertEqual(status, 200)
        self.assertIn("Secure", headers["Set-Cookie"])


class AgentPrivacyTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_baseline_is_private_even_if_a_loose_tmp_file_exists(self):
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "baseline.json"
            stale = Path(folder) / "baseline.json.tmp"
            stale.write_text("old")
            os.chmod(stale, 0o644)
            agent_service.save_baseline(destination, {"schema": 1})
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(destination.read_text())["schema"], 1)
            agent_service.save_baseline(destination, {"schema": 2})  # overwrite keeps it private
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_process_arguments_are_not_collected_by_default(self):
        commands = []

        def fake(command, timeout=8):
            commands.append(list(command))
            return "PID USER COMMAND\n 1 root init\n" if command[0] == "ps" else ""

        with patch.object(endpoint_audit.platform, "system", return_value="Linux"), \
                patch.object(endpoint_audit, "_available", return_value=True), \
                patch.object(endpoint_audit, "run_readonly_command", side_effect=fake):
            default = endpoint_audit.collect_snapshot()
            with_args = endpoint_audit.collect_snapshot(include_args=True)
        ps_default = [c for c in commands if c[0] == "ps"][0]
        ps_args = [c for c in commands if c[0] == "ps"][1]
        self.assertEqual(ps_default, ["ps", "-eo", "pid,user,comm"])
        self.assertEqual(ps_args, ["ps", "-eo", "pid,user,comm,args"])
        self.assertEqual(default["process_arguments"], "not-collected")
        self.assertEqual(with_args["process_arguments"], "redacted")

    def test_command_line_secrets_are_redacted(self):
        cases = {
            "mysql --password=hunter2 -h db": "hunter2",
            "tool --token abcdef123456 run": "abcdef123456",
            "app API_KEY=sk-live-999 start": "sk-live-999",
            "curl https://user:s3cret@example.com/x": "s3cret",
            "curl -H Authorization: Bearer abcdefghijklmnop https://x": "abcdefghijklmnop",
        }
        for line, secret in cases.items():
            with self.subTest(line=line):
                redacted = endpoint_audit.redact_command_line(line)
                self.assertNotIn(secret, redacted)
                self.assertIn("[REDACTED]", redacted)
        self.assertEqual(endpoint_audit.redact_command_line("nginx -g daemon off;"), "nginx -g daemon off;")
        self.assertLessEqual(len(endpoint_audit.redact_command_line("x" * 1000)), 303)


if __name__ == "__main__":
    unittest.main()
