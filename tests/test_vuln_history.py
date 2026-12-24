"""Tests for vuln_history (in-memory sqlite, no external state)."""

from __future__ import annotations

import sqlite3
import unittest

import vuln_history


def _conn(case=None):
    db = sqlite3.connect(":memory:")
    vuln_history.ensure_schema(db)
    if case is not None:
        case.addCleanup(db.close)
    return db


class VulnHistoryTests(unittest.TestCase):
    def test_record_findings_new_is_open(self):
        db = _conn(self)
        counts = vuln_history.record_findings(
            db, [{"asset_id": "A1", "cve": "CVE-1", "product": "nginx", "version": "1.0"}], now=100.0
        )
        self.assertEqual(counts, {"new": 1, "updated": 0, "reopened": 0})
        rows = vuln_history.open_findings(db, "A1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "open")
        self.assertEqual(rows[0]["first_seen"], 100.0)
        self.assertEqual(rows[0]["last_check"], 100.0)

    def test_re_record_updates_last_check_keeps_first_seen(self):
        db = _conn(self)
        vuln_history.record_findings(
            db, [{"asset_id": "A1", "cve": "CVE-1", "product": "nginx", "version": "1.0"}], now=100.0
        )
        counts = vuln_history.record_findings(
            db, [{"asset_id": "A1", "cve": "CVE-1", "product": "nginx", "version": "1.1"}], now=200.0
        )
        self.assertEqual(counts, {"new": 0, "updated": 1, "reopened": 0})
        rows = vuln_history.timeline(db, asset_id="A1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "open")
        self.assertEqual(rows[0]["first_seen"], 100.0)
        self.assertEqual(rows[0]["last_seen"], 200.0)
        self.assertEqual(rows[0]["last_check"], 200.0)
        self.assertEqual(rows[0]["version"], "1.1")

    def test_fixed_row_reappearing_reopens(self):
        db = _conn(self)
        vuln_history.record_findings(
            db, [{"asset_id": "A1", "cve": "CVE-1", "product": "nginx"}], now=100.0
        )
        # Close it by absence, then observe it again.
        vuln_history.mark_missing_fixed(db, set(), now=150.0)
        self.assertEqual(vuln_history.status_counts(db).get("fixed"), 1)
        counts = vuln_history.record_findings(
            db, [{"asset_id": "A1", "cve": "CVE-1", "product": "nginx"}], now=200.0
        )
        self.assertEqual(counts["reopened"], 1)
        self.assertEqual(counts["updated"], 0)
        self.assertEqual(counts["new"], 0)
        rows = vuln_history.timeline(db, asset_id="A1")
        self.assertEqual(rows[0]["status"], "reopened")

    def test_mark_missing_fixed_closes_absent_open_row(self):
        db = _conn(self)
        vuln_history.record_findings(
            db,
            [
                {"asset_id": "A1", "cve": "CVE-1", "product": "nginx"},
                {"asset_id": "A1", "cve": "CVE-2", "product": "nginx"},
            ],
            now=100.0,
        )
        # CVE-2 is no longer observed in the latest scan.
        fixed = vuln_history.mark_missing_fixed(db, {("A1", "CVE-1", "nginx")}, now=300.0)
        self.assertEqual(fixed, 1)
        self.assertEqual(vuln_history.status_counts(db).get("fixed"), 1)
        self.assertEqual(vuln_history.status_counts(db).get("open"), 1)
        self.assertTrue(vuln_history.vuln_exists(db, "A1", "CVE-1", "nginx"))

    def test_malformed_finding_skipped_without_raising(self):
        db = _conn(self)
        counts = vuln_history.record_findings(
            db,
            [
                {"asset_id": "A1", "cve": "CVE-1", "product": "nginx"},
                {"asset_id": "A1"},          # missing cve -> skipped
                "not-a-dict",                 # non-dict -> skipped
                {"cve": "CVE-9"},             # missing asset_id -> skipped
            ],
            now=100.0,
        )
        self.assertEqual(counts, {"new": 1, "updated": 0, "reopened": 0})
        self.assertEqual(len(vuln_history.timeline(db)), 1)

    def test_open_findings_excludes_fixed(self):
        db = _conn(self)
        vuln_history.record_findings(
            db,
            [
                {"asset_id": "A1", "cve": "CVE-1", "product": "nginx"},
                {"asset_id": "A1", "cve": "CVE-2", "product": "nginx"},
            ],
            now=100.0,
        )
        vuln_history.mark_missing_fixed(db, {("A1", "CVE-1", "nginx")}, now=200.0)
        opens = vuln_history.open_findings(db, "A1")
        self.assertEqual([r["cve"] for r in opens], ["CVE-1"])
        self.assertNotIn("fixed", {r["status"] for r in opens})

    def test_status_counts(self):
        db = _conn(self)
        vuln_history.record_findings(
            db,
            [
                {"asset_id": "A1", "cve": "CVE-1", "product": "nginx"},
                {"asset_id": "A1", "cve": "CVE-2", "product": "nginx"},
                {"asset_id": "A2", "cve": "CVE-3", "product": "apache"},
            ],
            now=100.0,
        )
        vuln_history.mark_missing_fixed(db, {("A1", "CVE-1", "nginx"), ("A2", "CVE-3", "apache")}, now=200.0)
        counts = vuln_history.status_counts(db)
        self.assertEqual(counts.get("open"), 2)
        self.assertEqual(counts.get("fixed"), 1)

    def test_ensure_schema_idempotent(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        vuln_history.ensure_schema(db)
        vuln_history.ensure_schema(db)  # must not raise
        self.assertTrue(vuln_history.vuln_exists(db, "nope", "nope", "nope") is False)


if __name__ == "__main__":
    unittest.main()
