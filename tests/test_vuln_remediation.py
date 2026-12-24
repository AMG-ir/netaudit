"""Unit tests for vuln_remediation (Remediation Tracking).

Uses an in-memory sqlite DB. The history module normally owns ``vmc_remediation``'s
companion table ``vmc_vulns``; here we create both in setUp to simulate the joined
state so set_status/stats/sla_overdue/open_count have data to operate on."""

import sqlite3
import time
import unittest

import vuln_remediation as vr


VMC_VULNS_DDL = """
CREATE TABLE vmc_vulns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT,
    cve TEXT,
    product TEXT,
    version TEXT,
    cvss REAL,
    severity TEXT,
    confidence TEXT,
    source TEXT,
    status TEXT,
    first_seen REAL,
    last_seen REAL,
    last_check REAL,
    UNIQUE(asset_id, cve, product)
)
"""


class RemediationTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(VMC_VULNS_DDL)
        vr.ensure_schema(self.conn)
        self.addCleanup(self.conn.close)

    def _add_vuln(self, asset_id="host-1", cve="CVE-2024-0001", product="nginx",
                  status="open", first_seen=None):
        if first_seen is None:
            first_seen = time.time()
        self.conn.execute(
            "INSERT INTO vmc_vulns (asset_id, cve, product, status, first_seen) "
            "VALUES (?, ?, ?, ?, ?)",
            (asset_id, cve, product, status, first_seen),
        )
        self.conn.commit()

    def _status(self, asset_id="host-1", cve="CVE-2024-0001", product="nginx"):
        return self.conn.execute(
            "SELECT status FROM vmc_vulns WHERE asset_id=? AND cve=? AND product=?",
            (asset_id, cve, product),
        ).fetchone()[0]

    def test_set_status_valid_updates_and_logs(self):
        self._add_vuln(status="open")
        ok = vr.set_status(self.conn, "host-1", "CVE-2024-0001", "nginx",
                           "fixed", actor="alice", note="patched", now=1000.0)
        self.assertTrue(ok)
        self.assertEqual(self._status(), "fixed")
        evs = vr.events(self.conn)
        self.assertEqual(len(evs), 1)
        e = evs[0]
        self.assertEqual(e["from_status"], "open")
        self.assertEqual(e["to_status"], "fixed")
        self.assertEqual(e["actor"], "alice")
        self.assertEqual(e["note"], "patched")
        self.assertEqual(e["at"], 1000.0)

    def test_set_status_invalid_returns_false_no_write(self):
        self._add_vuln(status="open")
        ok = vr.set_status(self.conn, "host-1", "CVE-2024-0001", "nginx", "bogus")
        self.assertFalse(ok)
        self.assertEqual(self._status(), "open")
        self.assertEqual(vr.events(self.conn), [])

    def test_set_status_missing_vuln_returns_false(self):
        ok = vr.set_status(self.conn, "ghost", "CVE-404", "none", "fixed")
        self.assertFalse(ok)
        self.assertEqual(vr.events(self.conn), [])

    def test_events_ordered_ascending(self):
        self._add_vuln(status="open")
        vr.set_status(self.conn, "host-1", "CVE-2024-0001", "nginx", "acknowledged", now=10.0)
        vr.set_status(self.conn, "host-1", "CVE-2024-0001", "nginx", "fixed", now=20.0)
        vr.set_status(self.conn, "host-1", "CVE-2024-0001", "nginx", "reopened", now=30.0)
        evs = vr.events(self.conn)
        self.assertEqual([e["to_status"] for e in evs], ["acknowledged", "fixed", "reopened"])
        self.assertEqual([e["at"] for e in evs], [10.0, 20.0, 30.0])

    def test_stats_counts_by_status(self):
        self._add_vuln(cve="CVE-A", status="open")
        self._add_vuln(cve="CVE-B", status="open")
        self._add_vuln(cve="CVE-C", status="fixed")
        s = vr.stats(self.conn)
        self.assertEqual(s.get("open"), 2)
        self.assertEqual(s.get("fixed"), 1)

    def test_sla_overdue_filters_by_age(self):
        now = 1_000_000.0
        old = now - 40 * 86400
        recent = now - 5 * 86400
        self._add_vuln(cve="CVE-OLD", status="open", first_seen=old)
        self._add_vuln(cve="CVE-NEW", status="open", first_seen=recent)
        overdue = vr.sla_overdue(self.conn, days=30, now=now)
        cves = [r["cve"] for r in overdue]
        self.assertIn("CVE-OLD", cves)
        self.assertNotIn("CVE-NEW", cves)
        self.assertTrue(all(isinstance(r, dict) for r in overdue))

    def test_sla_overdue_excludes_terminal_states(self):
        now = 1_000_000.0
        old = now - 40 * 86400
        self._add_vuln(cve="CVE-FIXED", status="fixed", first_seen=old)
        self._add_vuln(cve="CVE-RISK", status="accepted_risk", first_seen=old)
        self._add_vuln(cve="CVE-ACK", status="acknowledged", first_seen=old)
        cves = [r["cve"] for r in vr.sla_overdue(self.conn, days=30, now=now)]
        self.assertEqual(cves, ["CVE-ACK"])

    def test_open_count_excludes_fixed_and_accepted_risk(self):
        self._add_vuln(cve="CVE-1", status="open")
        self._add_vuln(cve="CVE-2", status="acknowledged")
        self._add_vuln(cve="CVE-3", status="reopened")
        self._add_vuln(cve="CVE-4", status="fixed")
        self._add_vuln(cve="CVE-5", status="accepted_risk")
        self.assertEqual(vr.open_count(self.conn), 3)


if __name__ == "__main__":
    unittest.main()
