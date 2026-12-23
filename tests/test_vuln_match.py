"""Tests for the VMC CVE/CPE matching engine (vuln_match).

Focus on the honesty constraints: curated CPEs only for known daemons, ``cvss``
never fabricated, ``severity`` derived only from a present score, malformed CSV
rows skipped, and ``match_assets`` delegating to the shared matcher without
writing the database.
"""

import json
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import vuln_match


class ProductToCpeTests(unittest.TestCase):
    def test_known_daemons_map(self):
        self.assertEqual(vuln_match.product_to_cpe("OpenSSH"), "cpe:/a:openbsd:openssh")
        self.assertEqual(vuln_match.product_to_cpe("OpenSSH_8.2"), "cpe:/a:openbsd:openssh")
        self.assertEqual(vuln_match.product_to_cpe("nginx"), "cpe:/a:nginx:nginx")

    def test_multiword_and_case(self):
        self.assertEqual(vuln_match.product_to_cpe("Apache HTTP Server 2.4"),
                         "cpe:/a:apache:http_server")
        self.assertEqual(vuln_match.product_to_cpe("  OpenSSL "), "cpe:/a:openssl:openssl")

    def test_unknown_is_none(self):
        self.assertIsNone(vuln_match.product_to_cpe("totally-unknown-daemon"))
        self.assertIsNone(vuln_match.product_to_cpe(""))
        self.assertIsNone(vuln_match.product_to_cpe(None))

    def test_bare_apache_not_mapped(self):
        # "apache" alone is ambiguous (Tomcat, SVN, ...); we must not guess http_server.
        self.assertIsNone(vuln_match.product_to_cpe("apache tomcat"))


class NormalizeAdvisoriesTests(unittest.TestCase):
    def test_operator_list_passthrough_enriches_cpe(self):
        raw = [{"product": "openssh", "below": "8.0", "cve": "CVE-1"}]
        out = vuln_match.normalize_advisories(raw)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["cpe"], "cpe:/a:openbsd:openssh")
        self.assertEqual(out[0]["below"], "8.0")
        self.assertIsNone(out[0]["cvss"])  # not invented

    def test_operator_list_preserves_given_cvss(self):
        raw = [{"product": "nginx", "below": "1.20", "cve": "CVE-2", "cvss": 7.5}]
        out = vuln_match.normalize_advisories(raw)
        self.assertEqual(out[0]["cvss"], 7.5)

    def test_osv_cache_dict_produces_matchable(self):
        cache = {"schema": 2, "advisories": [{
            "package": "openssh", "ecosystem": "Linux", "cves": ["CVE-OSV"],
            "fixed": "8.0", "intervals": [{"introduced": "0", "fixed": "8.0", "last_affected": None}],
        }]}
        out = vuln_match.normalize_advisories(cache)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["product"], "openssh")
        self.assertEqual(out[0]["below"], "8.0")
        self.assertEqual(out[0]["cve"], "CVE-OSV")
        self.assertIsNone(out[0]["cvss"])

    def test_empty_inputs(self):
        self.assertEqual(vuln_match.normalize_advisories(None), [])
        self.assertEqual(vuln_match.normalize_advisories([]), [])


class ParseNvdCsvTests(unittest.TestCase):
    def test_reads_good_row_skips_malformed(self):
        csv_text = (
            "cve_id,product,version_end_excluding,cvss_v3_score\n"
            "CVE-2024-0001,openssh,8.9,9.8\n"
            ",missingcve,1.0,5.0\n"          # no CVE -> skipped
            "CVE-2024-0002,,2.0,7.0\n"        # no product -> skipped
        )
        out = vuln_match.parse_nvd_csv(csv_text)
        self.assertEqual(len(out), 1)
        row = out[0]
        self.assertEqual(row["cve"], "CVE-2024-0001")
        self.assertEqual(row["product"], "openssh")
        self.assertEqual(row["below"], "8.9")
        self.assertEqual(row["cvss"], 9.8)
        self.assertEqual(row["cpe"], "cpe:/a:openbsd:openssh")

    def test_missing_cvss_column_is_none(self):
        csv_text = "cve_id,product,version_end_excluding\nCVE-9,nginx,1.20\n"
        out = vuln_match.parse_nvd_csv(csv_text)
        self.assertEqual(len(out), 1)
        self.assertIsNone(out[0]["cvss"])

    def test_inclusive_version_maps_to_last_affected(self):
        csv_text = "cve,id,product,version_end_including\nCVE-7,extra,vsftpd,3.0.3\n"
        out = vuln_match.parse_nvd_csv(csv_text)
        self.assertEqual(out[0]["last_affected"], "3.0.3")
        self.assertIsNone(out[0]["below"])


class MatchAssetsTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE vmc_assets (asset_id TEXT PRIMARY KEY, ip TEXT, mac TEXT, "
            "vendor TEXT, os TEXT, hostname TEXT, services_json TEXT, first_seen REAL, "
            "last_seen REAL, source TEXT)")
        services = json.dumps([{"product": "OpenSSH", "version": "7.2", "service": "ssh", "port": 22}])
        self.conn.execute("INSERT INTO vmc_assets (asset_id, services_json) VALUES (?, ?)",
                          ("A1", services))
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_single_finding_with_cpe_and_no_cvss(self):
        advisories = [{"product": "openssh", "below": "8.0", "cve": "CVE-TEST"}]
        findings = vuln_match.match_assets(self.conn, advisories)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["asset_id"], "A1")
        self.assertEqual(f["cve"], "CVE-TEST")
        self.assertEqual(f["product"], "openssh")
        self.assertEqual(f["version"], "7.2")
        self.assertEqual(f["cpe"], "cpe:/a:openbsd:openssh")
        self.assertIsNone(f["cvss"])  # not fabricated
        self.assertEqual(f["source"], "vmc")

    def test_match_assets_does_not_write(self):
        advisories = [{"product": "openssh", "below": "8.0", "cve": "CVE-TEST"}]
        vuln_match.match_assets(self.conn, advisories)
        tables = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("vmc_vulns", tables)

    def test_unknown_version_never_matches(self):
        services = json.dumps([{"product": "OpenSSH"}])  # no version
        self.conn.execute("INSERT INTO vmc_assets (asset_id, services_json) VALUES (?, ?)",
                          ("A2", services))
        self.conn.commit()
        advisories = [{"product": "openssh", "below": "8.0", "cve": "CVE-TEST"}]
        findings = vuln_match.match_assets(self.conn, advisories)
        # only A1 matches; A2 (no version) contributes nothing
        self.assertEqual({f["asset_id"] for f in findings}, {"A1"})

    def test_dict_shaped_services_json(self):
        services = json.dumps({"22": {"product": "nginx", "version": "1.10", "service": "http"}})
        self.conn.execute("INSERT INTO vmc_assets (asset_id, services_json) VALUES (?, ?)",
                          ("A3", services))
        self.conn.commit()
        advisories = [{"product": "nginx", "below": "1.20", "cve": "CVE-N", "cvss": 7.5}]
        findings = vuln_match.match_assets(self.conn, advisories)
        nginx = [f for f in findings if f["product"] == "nginx"]
        self.assertEqual(len(nginx), 1)
        self.assertEqual(nginx[0]["cvss"], 7.5)  # cvss carried from advisory
        self.assertEqual(nginx[0]["cpe"], "cpe:/a:nginx:nginx")


class FindingsToVulnRowsTests(unittest.TestCase):
    def test_severity_from_cvss(self):
        findings = [
            {"asset_id": "A", "cve": "C1", "product": "p", "version": "1", "cvss": 9.5, "confidence": "MEDIUM", "source": "vmc"},
            {"asset_id": "A", "cve": "C2", "product": "p", "version": "1", "cvss": 7.5, "confidence": "MEDIUM", "source": "vmc"},
            {"asset_id": "A", "cve": "C3", "product": "p", "version": "1", "cvss": 5.0, "confidence": "MEDIUM", "source": "vmc"},
            {"asset_id": "A", "cve": "C4", "product": "p", "version": "1", "cvss": 2.0, "confidence": "MEDIUM", "source": "vmc"},
            {"asset_id": "A", "cve": "C5", "product": "p", "version": "1", "cvss": None, "confidence": "MEDIUM", "source": "vmc"},
        ]
        rows = vuln_match.findings_to_vuln_rows(findings)
        sev = {r["cve"]: r["severity"] for r in rows}
        self.assertEqual(sev["C1"], "CRITICAL")
        self.assertEqual(sev["C2"], "HIGH")
        self.assertEqual(sev["C3"], "MEDIUM")
        self.assertEqual(sev["C4"], "LOW")
        self.assertIsNone(sev["C5"])

    def test_output_shape(self):
        rows = vuln_match.findings_to_vuln_rows(
            [{"asset_id": "A", "cve": "C", "product": "p", "version": "1", "cvss": 4.5, "confidence": "MEDIUM"}])
        self.assertEqual(set(rows[0].keys()),
                         {"asset_id", "cve", "product", "version", "cpe", "cvss", "severity", "confidence", "source"})
        self.assertEqual(rows[0]["source"], "vmc")  # default when finding lacked source


if __name__ == "__main__":
    unittest.main()
