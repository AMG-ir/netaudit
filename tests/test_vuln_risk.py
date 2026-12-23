"""Tests for vuln_risk (VMC risk prioritization).

Uses an in-memory sqlite DB with the shared VMC schema created locally, so the module
is exercised against the real contract without touching any other test or fixture.
"""

import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import vuln_risk  # noqa: E402


SCHEMA = """
CREATE TABLE vmc_assets (
    asset_id TEXT PRIMARY KEY, ip TEXT, mac TEXT, vendor TEXT, os TEXT,
    hostname TEXT, services_json TEXT, first_seen REAL, last_seen REAL, source TEXT
);
CREATE TABLE vmc_vulns (
    id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, cve TEXT, product TEXT,
    version TEXT, cvss REAL, severity TEXT, confidence TEXT, source TEXT, status TEXT,
    first_seen REAL, last_seen REAL, last_check REAL,
    UNIQUE(asset_id, cve, product)
);
"""


def fresh_db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    return conn


def add_asset(conn, asset_id, ip=None, hostname=None):
    conn.execute(
        "INSERT INTO vmc_assets (asset_id, ip, hostname) VALUES (?, ?, ?)",
        (asset_id, ip, hostname),
    )


def add_vuln(conn, asset_id, cve, cvss=None, severity=None,
             confidence="HIGH", status="open", product="prod"):
    conn.execute(
        "INSERT INTO vmc_vulns (asset_id, cve, product, cvss, severity, confidence, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (asset_id, cve, product, cvss, severity, confidence, status),
    )


class SeverityBands(unittest.TestCase):
    def test_bands_and_edge_values(self):
        self.assertEqual(vuln_risk.severity_from_cvss(9.8), "CRITICAL")
        self.assertEqual(vuln_risk.severity_from_cvss(9.0), "CRITICAL")
        self.assertEqual(vuln_risk.severity_from_cvss(7.5), "HIGH")
        self.assertEqual(vuln_risk.severity_from_cvss(7.0), "HIGH")
        self.assertEqual(vuln_risk.severity_from_cvss(5.0), "MEDIUM")
        self.assertEqual(vuln_risk.severity_from_cvss(4.0), "MEDIUM")
        self.assertEqual(vuln_risk.severity_from_cvss(3.9), "LOW")
        self.assertEqual(vuln_risk.severity_from_cvss(0.1), "LOW")
        # Explicit zero is a real score meaning "no risk", not an unknown.
        self.assertEqual(vuln_risk.severity_from_cvss(0), "NONE")
        self.assertEqual(vuln_risk.severity_from_cvss(0.0), "NONE")
        # Unknown / non-numeric -> None so callers can distinguish from NONE.
        self.assertIsNone(vuln_risk.severity_from_cvss(None))
        self.assertIsNone(vuln_risk.severity_from_cvss("9.8"))
        self.assertIsNone(vuln_risk.severity_from_cvss(True))

    def test_effective_severity_precedence(self):
        self.assertEqual(vuln_risk.effective_severity({"severity": "high", "cvss": 1.0}), "HIGH")
        self.assertEqual(vuln_risk.effective_severity({"severity": "", "cvss": 9.5}), "CRITICAL")
        # Unquantified (no severity, no usable CVSS) -> conservative MEDIUM.
        self.assertEqual(vuln_risk.effective_severity({"severity": None, "cvss": None}), "MEDIUM")
        # CVSS 0 is quantified -> NONE, not the MEDIUM default.
        self.assertEqual(vuln_risk.effective_severity({"severity": None, "cvss": 0.0}), "NONE")


class ScoreAsset(unittest.TestCase):
    def test_single_critical_high_confidence(self):
        conn = fresh_db()
        add_asset(conn, "A1", "10.0.0.1", "srv1")
        add_vuln(conn, "A1", "CVE-2024-0001", cvss=9.8, confidence="HIGH")
        result = vuln_risk.score_asset(conn, "A1")
        self.assertEqual(result["asset_id"], "A1")
        self.assertGreaterEqual(result["score"], 55)
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["open_vulns"], 1)
        self.assertEqual(result["by_severity"]["CRITICAL"], 1)
        self.assertIn("CVE-2024-0001", result["top_cves"])
        conn.close()

    def test_no_open_vulns_scores_zero(self):
        conn = fresh_db()
        add_asset(conn, "A0", "10.0.0.9", "idle")
        result = vuln_risk.score_asset(conn, "A0")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "NONE")
        self.assertEqual(result["open_vulns"], 0)
        self.assertEqual(result["top_cves"], [])
        conn.close()


class Saturation(unittest.TestCase):
    def test_many_low_below_one_critical(self):
        conn = fresh_db()
        add_asset(conn, "LOW", "10.0.0.2", "many-lows")
        add_asset(conn, "CRIT", "10.0.0.3", "one-critical")
        # Pile up six LOW findings; the saturating model keeps them far from 100.
        for i in range(6):
            add_vuln(conn, "LOW", "CVE-LOW-%d" % i, cvss=2.0, confidence="HIGH")
        add_vuln(conn, "CRIT", "CVE-CRIT", cvss=9.8, confidence="HIGH")

        low = vuln_risk.score_asset(conn, "LOW")
        crit = vuln_risk.score_asset(conn, "CRIT")
        self.assertGreater(crit["score"], low["score"])
        self.assertLess(low["score"], 100)
        self.assertEqual(low["by_severity"]["LOW"], 6)
        conn.close()


class FixedExcluded(unittest.TestCase):
    def test_fixed_status_not_scored(self):
        conn = fresh_db()
        add_asset(conn, "A1", "10.0.0.4", "patched")
        add_vuln(conn, "A1", "CVE-FIXED", cvss=9.8, confidence="HIGH", status="fixed")
        result = vuln_risk.score_asset(conn, "A1")
        self.assertEqual(result["open_vulns"], 0)
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "NONE")
        conn.close()

    def test_acknowledged_and_reopened_are_open(self):
        conn = fresh_db()
        add_asset(conn, "A1")
        add_vuln(conn, "A1", "CVE-A", cvss=9.8, confidence="HIGH", status="acknowledged")
        add_vuln(conn, "A1", "CVE-B", cvss=8.0, confidence="HIGH", status="reopened")
        result = vuln_risk.score_asset(conn, "A1")
        self.assertEqual(result["open_vulns"], 2)
        conn.close()


class Prioritize(unittest.TestCase):
    def test_orders_by_score_desc(self):
        conn = fresh_db()
        add_asset(conn, "idle", "10.0.0.10", "idle")
        add_asset(conn, "lows", "10.0.0.11", "lows")
        add_asset(conn, "crit", "10.0.0.12", "crit")
        for i in range(3):
            add_vuln(conn, "lows", "CVE-L-%d" % i, cvss=2.0, confidence="HIGH")
        add_vuln(conn, "crit", "CVE-C", cvss=9.8, confidence="HIGH")

        ranked = vuln_risk.prioritize(conn)
        scores = [item["score"] for item in ranked]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(ranked[0]["asset_id"], "crit")
        self.assertEqual(ranked[-1]["asset_id"], "idle")
        self.assertEqual(ranked[0]["ip"], "10.0.0.12")
        conn.close()

    def test_top_limits_length(self):
        conn = fresh_db()
        for i in range(5):
            add_asset(conn, "a%d" % i)
            add_vuln(conn, "a%d" % i, "CVE-%d" % i, cvss=9.8, confidence="HIGH")
        self.assertEqual(len(vuln_risk.prioritize(conn, top=2)), 2)
        conn.close()


class PortfolioSummary(unittest.TestCase):
    def test_counts_and_critical_assets(self):
        conn = fresh_db()
        add_asset(conn, "A1", "10.0.0.1")
        add_asset(conn, "A2", "10.0.0.2")
        add_asset(conn, "A3", "10.0.0.3")
        add_vuln(conn, "A1", "CVE-1", cvss=9.8, confidence="HIGH")   # CRITICAL
        add_vuln(conn, "A1", "CVE-2", cvss=7.5, confidence="HIGH")   # HIGH
        add_vuln(conn, "A2", "CVE-3", cvss=5.0, confidence="HIGH")   # MEDIUM
        add_vuln(conn, "A3", "CVE-4", cvss=9.9, confidence="HIGH")   # CRITICAL
        add_vuln(conn, "A3", "CVE-5", cvss=2.0, confidence="HIGH", status="fixed")  # excluded

        summary = vuln_risk.portfolio_summary(conn)
        self.assertEqual(summary["assets"], 3)
        self.assertEqual(summary["open_vulns"], 4)
        self.assertEqual(summary["by_severity"]["CRITICAL"], 2)
        self.assertEqual(summary["by_severity"]["HIGH"], 1)
        self.assertEqual(summary["by_severity"]["MEDIUM"], 1)
        self.assertEqual(summary["by_severity"]["LOW"], 0)
        self.assertEqual(summary["critical_assets"], 2)
        self.assertEqual(len(summary["top_risk"]), 3)
        self.assertEqual(summary["top_risk"][0]["asset_id"] in ("A1", "A3"), True)
        conn.close()


if __name__ == "__main__":
    unittest.main()
