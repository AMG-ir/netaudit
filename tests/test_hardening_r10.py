"""Round-10 hardening regressions (verified against the external AI review):

  #1  Windows Live Traffic counted zero UDP connections because sample_connections()
      ran `netstat -an -p TCP` (TCP only) while the parser looked for UDP lines, and
      Windows indents its rows so startswith("udp") never matched.
  #4  advanced_audit version comparison treated a prerelease (1.0.0-rc1) as EQUAL to
      the final release (1.0.0), which could miss a flaw fixed at 1.0.0 or mis-scope a
      range. The numeric core is intentionally still (1,0,0); ordering is added on top.
"""
import unittest
from unittest import mock

import advanced_audit
import traffic_monitor

WIN_NETSTAT = (
    "  Proto  Local Address          Foreign Address        State\r\n"
    "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING\r\n"
    "  TCP    127.0.0.1:49709        127.0.0.1:54321        ESTABLISHED\r\n"
    "  UDP    0.0.0.0:5353           *:*                    \r\n"
    "  UDP    [::]:5353              *:*                    \r\n"
)

MAC_NETSTAT = (
    "Active Internet connections (including servers)\r\n"
    "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\r\n"
    "tcp4       0      0  127.0.0.1.8765         127.0.0.1.52011        ESTABLISHED\r\n"
    "tcp4       0      0  *.8765                 .*                     LISTEN\r\n"
    "udp4       0      0  *.5353                 .*\r\n"
)


class WindowsUdpCountTests(unittest.TestCase):
    def test_parser_counts_indented_windows_udp(self):
        got = traffic_monitor._parse_netstat_an(WIN_NETSTAT)
        self.assertEqual(got["udp"], 2, "indented UDP rows must be counted")
        self.assertEqual(got["established"], 1)
        self.assertEqual(got["listen"], 1)

    def test_parser_still_counts_macos_udp(self):
        got = traffic_monitor._parse_netstat_an(MAC_NETSTAT)
        self.assertEqual(got["udp"], 1)
        self.assertEqual(got["listen"], 1)

    def test_sample_connections_does_not_restrict_to_tcp(self):
        seen = []

        def fake_run(cmd):
            seen.append(list(cmd))
            return WIN_NETSTAT

        with mock.patch.object(traffic_monitor.platform, "system", return_value="Windows"), \
                mock.patch.object(traffic_monitor, "_run", fake_run):
            got = traffic_monitor.sample_connections()

        self.assertTrue(seen, "netstat should have been invoked")
        self.assertNotIn("-p", seen[0], "must not filter to a single protocol or UDP is lost")
        self.assertEqual(got["udp"], 2)


class PrereleaseVersionTests(unittest.TestCase):
    def test_numeric_core_is_unchanged(self):
        # The pre-existing guarantee: a build/rc digit must not inflate the core.
        self.assertEqual(advanced_audit._version_tuple("2.0.0-rc1"), (2, 0, 0))
        self.assertEqual(advanced_audit._version_tuple("v1.2.3"), (1, 2, 3))

    def test_prerelease_sorts_below_release(self):
        self.assertTrue(advanced_audit._version_lt(
            advanced_audit._version_sortkey("1.0.0-rc1"),
            advanced_audit._version_sortkey("1.0.0")))

    def test_equal_numeric_cores_are_equal(self):
        self.assertEqual(advanced_audit._version_cmp(
            advanced_audit._version_sortkey("8"), advanced_audit._version_sortkey("8.0")), 0)
        self.assertEqual(advanced_audit._version_cmp(
            advanced_audit._version_sortkey("1.0.0"), advanced_audit._version_sortkey("1.0.0.0")), 0)

    def test_prerelease_tag_ordering(self):
        self.assertTrue(advanced_audit._version_lt(
            advanced_audit._version_sortkey("1.0-beta2"),
            advanced_audit._version_sortkey("1.0-rc1")))
        self.assertTrue(advanced_audit._version_lt(
            advanced_audit._version_sortkey("1.0-rc1"),
            advanced_audit._version_sortkey("1.0-rc2")))

    def test_matcher_flags_prerelease_below_the_fix(self):
        advisories = [{"product": "widget", "below": "1.0.0", "cve": "CVE-2024-1"}]
        hit = advanced_audit.match_cve_advisories(
            [{"product": "widget", "version": "1.0.0-rc1"}], advisories)
        self.assertEqual([h["cve"] for h in hit], ["CVE-2024-1"])
        fixed = advanced_audit.match_cve_advisories(
            [{"product": "widget", "version": "1.0.0"}], advisories)
        self.assertEqual(fixed, [])


if __name__ == "__main__":
    unittest.main()
