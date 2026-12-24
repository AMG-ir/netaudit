"""Regression tests for the Vulnerability Management Center facade and its routes."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import web_monitor
import vuln_center
import vuln_assets
import vuln_history
import vuln_match
import vuln_remediation
import vuln_risk

REPORT = {
    "hosts": [
        {"ip": "10.0.0.5", "mac": "00:0C:42:11:22:33", "vendor": "MikroTik",
         "os_guess": {"os": "RouterOS", "method": "banner", "confidence": "medium"},
         "services": {"22": {"product": "OpenSSH", "version": "7.2", "service": "ssh"}}},
        {"ip": "10.0.0.9", "services": {"80": {"product": "nginx", "version": "1.18.0", "service": "http"}}},
    ]
}
ADVISORIES = [
    {"product": "openssh", "below": "8.0", "cve": "CVE-2024-AAAA", "cvss": 9.8},
    {"product": "nginx", "below": "1.20.0", "cve": "CVE-2024-BBBB"},  # no cvss -> stays None
]


def _memdb(test=None):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    vuln_center.init(conn)
    if test is not None:
        test.addCleanup(conn.close)
    return conn


class VulnCenterPipelineTests(unittest.TestCase):
    def test_ingest_records_assets_and_vulns(self):
        conn = _memdb(self)
        summary = vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        self.assertEqual(summary["assets"], 2)
        self.assertEqual(summary["new"], 2)
        ov = vuln_center.overview(conn)
        self.assertEqual(ov["summary"]["assets"], 2)
        self.assertEqual(ov["summary"]["open_vulns"], 2)
        # CRITICAL (9.8) asset must rank above the un-scored nginx finding.
        self.assertEqual(ov["assets"][0]["asset_id"], "10.0.0.5")

    def test_cvss_never_fabricated(self):
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        detail = vuln_center.asset_detail(conn, "10.0.0.9")
        nginx = [v for v in detail["vulns"] if v["cve"] == "CVE-2024-BBBB"][0]
        self.assertIsNone(nginx["cvss"])  # advisory had no score

    def test_rescan_of_observed_host_closes_gone_vuln(self):
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        # 10.0.0.5 re-observed but patched to 9.0 -> its CVE is fixed-by-absence.
        patched = {"hosts": [{"ip": "10.0.0.5",
                              "services": {"22": {"product": "OpenSSH", "version": "9.0"}}}]}
        summary = vuln_center.ingest_scan(conn, patched, ADVISORIES, now=2000.0)
        self.assertEqual(summary["fixed"], 1)

    def test_partial_scan_does_not_close_unobserved_asset(self):
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        # 10.0.0.5 is NOT in this scan; its open vuln must remain open (honest).
        only = {"hosts": [{"ip": "10.0.0.9", "services": {"80": {"product": "nginx", "version": "1.18.0"}}}]}
        summary = vuln_center.ingest_scan(conn, only, ADVISORIES, now=2000.0)
        self.assertEqual(summary["fixed"], 0)
        still_open = {v["asset_id"] for v in vuln_history.open_findings(conn)}
        self.assertIn("10.0.0.5", still_open)

    def test_versionless_observation_does_not_falsely_close(self):
        # P2 regression: a host re-observed but with NO detected version gives us no
        # evidence to judge its vuln -- it must NOT be auto-marked fixed.
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        no_version = {"hosts": [{"ip": "10.0.0.5", "services": {"22": {"service": "ssh"}}}]}
        summary = vuln_center.ingest_scan(conn, no_version, ADVISORIES, now=2000.0)
        self.assertEqual(summary["fixed"], 0)
        rows = vuln_history.open_findings(conn, asset_id="10.0.0.5")
        self.assertTrue(any(r["cve"] == "CVE-2024-AAAA" for r in rows))

    def test_cpe_is_persisted_and_surfaced(self):
        # CPE Matching must be real, not dead code: the curated CPE is stored and returned.
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        detail = vuln_center.asset_detail(conn, "10.0.0.5")
        openssh = [v for v in detail["vulns"] if v["cve"] == "CVE-2024-AAAA"][0]
        self.assertEqual(openssh["cpe"], "cpe:/a:openbsd:openssh")

    def test_empty_advisories_still_inventories_assets(self):
        conn = _memdb(self)
        summary = vuln_center.ingest_scan(conn, REPORT, [], now=1000.0)
        self.assertEqual(summary["assets"], 2)
        self.assertEqual(summary["new"], 0)  # no advisories -> no fabricated vulns
        self.assertEqual(vuln_center.overview(conn)["summary"]["open_vulns"], 0)

    def test_remediation_lifecycle_is_logged(self):
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        ok = vuln_center.set_remediation(conn, "10.0.0.9", "CVE-2024-BBBB", "nginx",
                                         "acknowledged", actor="matin", note="next window")
        self.assertTrue(ok)
        detail = vuln_center.asset_detail(conn, "10.0.0.9")
        events = [(e["from_status"], e["to_status"], e["actor"]) for e in detail["events"]]
        self.assertIn(("open", "acknowledged", "matin"), events)

    def test_remediation_rejects_bad_status(self):
        conn = _memdb(self)
        vuln_center.ingest_scan(conn, REPORT, ADVISORIES, now=1000.0)
        self.assertFalse(vuln_center.set_remediation(conn, "10.0.0.9", "CVE-2024-BBBB",
                                                     "nginx", "not-a-status"))

    def test_statuses_exposed(self):
        self.assertEqual(vuln_center.list_statuses(),
                         list(vuln_remediation.REMEDIATION_STATUSES))


class VulnCenterRouteTests(unittest.TestCase):
    """End-to-end: /api/vmc routes are wired, auth-gated, and round-trip."""

    def _server(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer
        tmp = tempfile.mkdtemp(); root = Path(tmp).resolve()
        patches = []
        for target, value in (("AUTH_FILE", root / "auth.json"), ("WEB_DATA_DIR", root / "web-data"),
                              ("IDS_DB", root / "ids.sqlite3"), ("VMC_DB", root / "vmc.sqlite3"),
                              ("CVE_CACHE_FILE", root / "web-data" / "cve-cache.json"),
                              ("STATE_DIR", root), ("INTEGRITY_ROOTS", []), ("SECURE_COOKIES", False)):
            p = patch.object(web_monitor, target, value); p.start(); patches.append(p)
        os.makedirs(root / "web-data", exist_ok=True)
        web_monitor.write_auth_record("pw-for-vmc")
        server = ThreadingHTTPServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, patches, http.client

    def _login(self, client_mod, port):
        conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("POST", "/api/login", json.dumps({"password": "pw-for-vmc"}),
                     {"Content-Type": "application/json"})
        r = conn.getresponse(); hdr = dict(r.getheaders()); r.read(); conn.close()
        return hdr["Set-Cookie"].split(";")[0]

    def test_vmc_routes_round_trip(self):
        server, patches, client_mod = self._server()
        try:
            port = server.server_address[1]
            cookie = self._login(client_mod, port)
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("GET", "/api/me", None, {"Cookie": cookie})
            r = conn.getresponse(); csrf = json.loads(r.read())["csrf_token"]; conn.close()

            # Seed the VMC store directly (as process_job would after a scan).
            db = vuln_center.open_db(web_monitor.VMC_DB)
            try:
                vuln_center.ingest_scan(db, REPORT, ADVISORIES, now=1000.0)
            finally:
                db.close()

            # GET /api/vmc (no CSRF needed for read).
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("GET", "/api/vmc", None, {"Cookie": cookie})
            r = conn.getresponse(); body = json.loads(r.read()); conn.close()
            self.assertEqual(r.status, 200)
            self.assertEqual(body["summary"]["open_vulns"], 2)
            self.assertIn("acknowledged", body["statuses"])

            # GET /api/vmc/asset?id=
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("GET", "/api/vmc/asset?id=10.0.0.9", None, {"Cookie": cookie})
            r = conn.getresponse(); detail = json.loads(r.read())["detail"]; conn.close()
            self.assertEqual(detail["asset"]["asset_id"], "10.0.0.9")

            # POST /api/vmc/remediate (write -> requires CSRF).
            payload = json.dumps({"asset_id": "10.0.0.9", "cve": "CVE-2024-BBBB",
                                  "product": "nginx", "status": "acknowledged", "actor": "tester"})
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/vmc/remediate", payload,
                         {"Cookie": cookie, "Content-Type": "application/json", "X-CSRF-Token": csrf})
            r = conn.getresponse(); out = json.loads(r.read()); conn.close()
            self.assertEqual(r.status, 200)
            self.assertTrue(out["ok"])

            # Without CSRF the write must be rejected.
            conn = client_mod.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/api/vmc/remediate", payload,
                         {"Cookie": cookie, "Content-Type": "application/json"})
            r = conn.getresponse(); r.read(); conn.close()
            self.assertIn(r.status, (401, 403))
        finally:
            server.shutdown()
            server.server_close()  # shutdown() stops the loop but leaves the listening socket open
            for p in patches:
                p.stop()


if __name__ == "__main__":
    unittest.main()
