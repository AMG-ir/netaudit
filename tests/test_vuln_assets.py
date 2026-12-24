"""Tests for the VMC asset inventory module (vuln_assets).

Run with: python -m unittest tests.test_vuln_assets -v
"""

import json
import sqlite3
import unittest

import vuln_assets


def fresh_db(case=None):
    conn = sqlite3.connect(":memory:")
    vuln_assets.ensure_schema(conn)
    if case is not None:
        case.addCleanup(conn.close)
    return conn


class AssetIdPrecedenceTest(unittest.TestCase):
    def test_ip_beats_mac_beats_hostname(self):
        self.assertEqual(
            vuln_assets.asset_id_for({"ip": "10.0.0.1", "mac": "aa:bb", "hostname": "h"}),
            "10.0.0.1",
        )
        self.assertEqual(
            vuln_assets.asset_id_for({"mac": "aa:bb:cc", "hostname": "h"}),
            "aa:bb:cc",
        )
        self.assertEqual(vuln_assets.asset_id_for({"hostname": "onlyhost"}), "onlyhost")

    def test_none_when_no_key(self):
        self.assertIsNone(vuln_assets.asset_id_for({}))
        self.assertIsNone(vuln_assets.asset_id_for({"ip": "   "}))

    def test_non_dict(self):
        self.assertIsNone(vuln_assets.asset_id_for(None))


class RecordAssetsTest(unittest.TestCase):
    def setUp(self):
        self.conn = fresh_db(self)
        self.report = {
            "started": 0,
            "target": "10.0.0.0/24",
            "hosts": [
                {
                    "ip": "10.0.0.5",
                    "mac": "00:11:22:33:44:55",
                    "vendor": "Acme",
                    "os_guess": {"os": "Linux 5.10", "method": "ttl", "confidence": "high"},
                    "services": {
                        "22": {"product": "OpenSSH", "version": "8.9", "service": "ssh"},
                        "80": {"product": "nginx", "version": "1.24", "service": "http"},
                    },
                },
                {"ip": "10.0.0.6", "services": {"443": {"service": "https"}}},
            ],
        }

    def test_count_and_fields(self):
        written = vuln_assets.record_assets(self.conn, self.report, now=1000.0)
        self.assertEqual(written, 2)
        self.assertEqual(vuln_assets.asset_count(self.conn), 2)

        full = vuln_assets.get_asset(self.conn, "10.0.0.5")
        self.assertEqual(full["mac"], "00:11:22:33:44:55")
        self.assertEqual(full["vendor"], "Acme")
        self.assertEqual(full["os"], "Linux 5.10")
        self.assertEqual(full["first_seen"], 1000.0)
        self.assertEqual(full["last_seen"], 1000.0)
        self.assertEqual(full["source"], "scan")
        ports = sorted(s["port"] for s in full["services"])
        self.assertEqual(ports, ["22", "80"])

        minimal = vuln_assets.get_asset(self.conn, "10.0.0.6")
        self.assertIsNone(minimal["mac"])
        self.assertIsNone(minimal["os"])
        self.assertEqual(len(minimal["services"]), 1)

    def test_services_json_is_valid_list(self):
        vuln_assets.record_assets(self.conn, self.report, now=1000.0)
        raw = self.conn.execute(
            "SELECT services_json FROM vmc_assets WHERE asset_id = ?", ("10.0.0.5",)
        ).fetchone()[0]
        parsed = json.loads(raw)
        self.assertIsInstance(parsed, list)
        self.assertTrue(all("port" in s for s in parsed))

    def test_rerecord_preserves_first_seen_advances_last_seen(self):
        vuln_assets.record_assets(self.conn, self.report, now=1000.0)
        vuln_assets.record_assets(self.conn, self.report, now=2000.0)
        self.assertEqual(vuln_assets.asset_count(self.conn), 2)
        asset = vuln_assets.get_asset(self.conn, "10.0.0.5")
        self.assertEqual(asset["first_seen"], 1000.0)
        self.assertEqual(asset["last_seen"], 2000.0)

    def test_skips_keyless_hosts(self):
        report = {"hosts": [{"services": {}}, {"ip": "1.2.3.4"}]}
        self.assertEqual(vuln_assets.record_assets(self.conn, report, now=5.0), 1)

    def test_empty_report(self):
        self.assertEqual(vuln_assets.record_assets(self.conn, {}, now=5.0), 0)
        self.assertEqual(vuln_assets.record_assets(self.conn, None, now=5.0), 0)


class CorruptServicesTest(unittest.TestCase):
    def test_list_assets_tolerates_bad_json(self):
        conn = fresh_db(self)
        conn.execute(
            "INSERT INTO vmc_assets (asset_id, services_json, first_seen, last_seen) "
            "VALUES (?, '{bad', 1.0, 2.0)",
            ("broken",),
        )
        conn.commit()
        assets = vuln_assets.list_assets(conn)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["services"], [])
        self.assertEqual(vuln_assets.asset_services(conn, "broken"), [])


class EnsureSchemaIdempotentTest(unittest.TestCase):
    def test_second_call_ok(self):
        conn = fresh_db(self)
        vuln_assets.ensure_schema(conn)
        self.assertEqual(vuln_assets.asset_count(conn), 0)


class AgentSnapshotTest(unittest.TestCase):
    def test_enriches_matching_asset(self):
        conn = fresh_db(self)
        vuln_assets.record_assets(
            conn,
            {"hosts": [{"ip": "10.0.0.9", "services": {"22": {"service": "ssh"}}}]},
            now=1000.0,
        )
        updated = vuln_assets.record_agent_snapshot(
            conn,
            {
                "ip": "10.0.0.9",
                "hostname": "web-01",
                "listeners": [{"address": "0.0.0.0", "port": "8080", "pid": 42}],
            },
            now=1500.0,
        )
        self.assertEqual(updated, 1)
        asset = vuln_assets.get_asset(conn, "10.0.0.9")
        self.assertEqual(asset["hostname"], "web-01")
        self.assertEqual(asset["source"], "agent")
        ports = sorted(s["port"] for s in asset["services"])
        self.assertEqual(ports, ["22", "8080"])

    def test_never_raises_on_partial_or_empty(self):
        conn = fresh_db(self)
        for snap in [None, {}, {"hostname": "x"}, {"ip": "no-such-asset"},
                     {"ip": "1.1.1.1", "listeners": "not-a-list"}]:
            self.assertIn(vuln_assets.record_agent_snapshot(conn, snap), (0, 1))

    def test_corrupt_stored_json_on_agent_update(self):
        conn = fresh_db(self)
        conn.execute(
            "INSERT INTO vmc_assets (asset_id, services_json, first_seen, last_seen) "
            "VALUES (?, '{oops', 1.0, 1.0)",
            ("10.0.0.7",),
        )
        conn.commit()
        self.assertEqual(
            vuln_assets.record_agent_snapshot(conn, {"ip": "10.0.0.7", "listeners": []}),
            1,
        )
        self.assertEqual(vuln_assets.asset_services(conn, "10.0.0.7"), [])


class ListAssetsOrderTest(unittest.TestCase):
    def test_ordered_by_last_seen_desc(self):
        conn = fresh_db(self)
        vuln_assets.record_assets(conn, {"hosts": [{"ip": "a"}]}, now=100.0)
        vuln_assets.record_assets(conn, {"hosts": [{"ip": "b"}]}, now=200.0)
        assets = vuln_assets.list_assets(conn)
        self.assertEqual([a["asset_id"] for a in assets], ["b", "a"])

    def test_get_asset_missing(self):
        conn = fresh_db(self)
        self.assertIsNone(vuln_assets.get_asset(conn, "nope"))


if __name__ == "__main__":
    unittest.main()
