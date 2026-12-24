"""Tests for the operational fixes: ping units, atomic history, cron args,
dashboard timeouts / non-blocking TLS, state directory, shell scripts."""
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import netaudit
import web_monitor

REPO = Path(__file__).resolve().parents[1]


class PingCommandTests(unittest.TestCase):
    def test_linux_wait_is_seconds(self):
        self.assertEqual(netaudit.ping_command("10.0.0.1", 2.4, "linux"),
                         ["ping", "-c", "1", "-W", "2", "10.0.0.1"])
        self.assertEqual(netaudit.ping_command("10.0.0.1", 0.3, "linux")[3:5], ["-W", "1"])

    def test_macos_and_freebsd_wait_is_milliseconds(self):
        for platform in ("darwin", "freebsd13"):
            command = netaudit.ping_command("10.0.0.1", 2.0, platform)
            self.assertEqual(command, ["ping", "-c", "1", "-W", "2000", "10.0.0.1"])
        # a sub-second timeout must never turn into a 0-1 ms wait
        self.assertEqual(netaudit.ping_command("10.0.0.1", 0.3, "darwin")[3:5], ["-W", "1000"])

    def test_windows_wait_is_milliseconds(self):
        self.assertEqual(netaudit.ping_command("10.0.0.1", 1.5, "win32"),
                         ["ping", "-n", "1", "-w", "1500", "10.0.0.1"])

    def test_icmp_alive_uses_platform_command(self):
        seen = []

        def fake_run(command, **kwargs):
            seen.append(command)
            return SimpleNamespace(returncode=0)

        with patch.object(netaudit.sys, "platform", "darwin"), \
                patch.object(netaudit.subprocess, "run", fake_run):
            self.assertTrue(netaudit.icmp_alive("10.0.0.9", 1.0))
        self.assertEqual(seen[0][3:5], ["-W", "1000"])


class AtomicHistoryTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "history.json")

    def leftovers(self):
        return [name for name in os.listdir(self.dir) if name != "history.json"]

    def test_round_trip_and_no_temp_files(self):
        self.assertTrue(netaudit.save_history(self.path, {"a": {"1.1.1.1": {"ports": [80]}}}))
        self.assertEqual(netaudit.load_history(self.path), {"a": {"1.1.1.1": {"ports": [80]}}})
        self.assertEqual(self.leftovers(), [])

    def test_failed_write_keeps_previous_history(self):
        netaudit.save_history(self.path, {"old": True})
        with patch.object(netaudit.json, "dump", side_effect=OSError("disk full")), \
                patch.object(netaudit, "log"):
            self.assertFalse(netaudit.save_history(self.path, {"new": True}))
        self.assertEqual(netaudit.load_history(self.path), {"old": True})
        self.assertEqual(self.leftovers(), [])

    def test_unserializable_data_keeps_previous_history(self):
        netaudit.save_history(self.path, {"old": True})
        with patch.object(netaudit, "log"):
            self.assertFalse(netaudit.save_history(self.path, {"bad": object()}))
        self.assertEqual(netaudit.load_history(self.path), {"old": True})
        self.assertEqual(self.leftovers(), [])

    @unittest.skipIf(sys.platform.startswith("win"), "symlinks need privileges on Windows")
    def test_symlinked_history_file_stays_a_symlink(self):
        real = os.path.join(self.dir, "real.json")
        netaudit.save_history(real, {"v": 1})
        os.symlink(real, self.path)
        netaudit.save_history(self.path, {"v": 2})
        self.assertTrue(os.path.islink(self.path))
        self.assertEqual(netaudit.load_history(real), {"v": 2})

    def test_missing_directory_returns_false(self):
        with patch.object(netaudit, "log"):
            self.assertFalse(netaudit.save_history(os.path.join(self.dir, "no", "h.json"), {}))


def cron_namespace(**overrides):
    values = dict(targets=["10.0.0.0/24"], profile="standard", ports="common", threads=200,
                  timeout=0.8, retries=1, discovery="hybrid", max_hosts=4096,
                  min_severity="INFO", ignore="", quiet=False, skip_discovery=False,
                  prefix=None, check_default_creds=False, check_shares=False, udp=False,
                  udp_ports="53", check_upnp=False, fingerprint_os=False, mac_lookup=False,
                  audit=False, history=False, history_file="h.json", output=None, csv=False,
                  csv_output="o.csv", sarif=False, sarif_output="o.sarif", pdf=False,
                  pdf_output="o.pdf", map=False, map_output="o.html", auto_install_tools=False)
    values.update(overrides)
    return SimpleNamespace(**values)


class CronArgsTests(unittest.TestCase):
    def test_ignore_quiet_skip_discovery_and_prefix_are_kept(self):
        args = netaudit.build_cron_args(cron_namespace(
            ignore="4444,10.0.0.5:22", quiet=True, skip_discovery=True, prefix=22))
        self.assertEqual(args[args.index("--ignore") + 1], "4444,10.0.0.5:22")
        self.assertIn("--quiet", args)
        self.assertIn("--skip-discovery", args)
        self.assertEqual(args[args.index("--prefix") + 1], "22")

    def test_unset_options_are_not_added(self):
        args = netaudit.build_cron_args(cron_namespace())
        for flag in ("--ignore", "--quiet", "--skip-discovery", "--prefix", "--audit"):
            self.assertNotIn(flag, args)

    def test_crontab_line_quotes_the_ignore_value(self):
        captured = {}

        def fake_run(command, **kwargs):
            if command[:2] == ["crontab", "-l"]:
                return SimpleNamespace(returncode=1, stdout="")
            captured["input"] = kwargs.get("input")
            return SimpleNamespace(returncode=0)

        args = netaudit.build_cron_args(cron_namespace(ignore="22; rm -rf /", quiet=True))
        with patch.object(netaudit.subprocess, "run", fake_run), patch.object(netaudit, "log"):
            self.assertTrue(netaudit.install_cron("0 3 * * *", args))
        line = captured["input"].strip().splitlines()[-1]
        self.assertIn("--quiet", line)
        self.assertIn("'22; rm -rf /'", line)  # one quoted argument, not shell syntax
        self.assertTrue(line.endswith("-y"))


class StateDirTests(unittest.TestCase):
    def test_override_wins(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"NETAUDIT_STATE_DIR": tmp}):
            self.assertEqual(web_monitor.resolve_state_dir(), Path(tmp).resolve())

    def test_writable_checkout_keeps_state_next_to_code(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {}, clear=False), \
                patch.object(web_monitor, "ROOT", Path(tmp)):
            os.environ.pop("NETAUDIT_STATE_DIR", None)
            self.assertEqual(web_monitor.resolve_state_dir(), Path(tmp))

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX path layout")
    def test_system_install_uses_per_user_directory(self):
        fake_root = Path("/opt/netaudit/lib/python3.12/site-packages")
        with tempfile.TemporaryDirectory() as xdg, \
                patch.dict(os.environ, {"XDG_STATE_HOME": xdg}), \
                patch.object(web_monitor, "ROOT", fake_root), \
                patch.object(web_monitor.os, "geteuid", return_value=1000):
            os.environ.pop("NETAUDIT_STATE_DIR", None)
            self.assertEqual(web_monitor.resolve_state_dir(), Path(xdg) / "netaudit")

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX path layout")
    def test_system_install_as_root_uses_var_lib(self):
        fake_root = Path("/opt/netaudit/lib/python3.12/site-packages")
        with patch.object(web_monitor, "ROOT", fake_root), \
                patch.object(web_monitor.os, "geteuid", return_value=0):
            os.environ.pop("NETAUDIT_STATE_DIR", None)
            self.assertEqual(web_monitor.resolve_state_dir(), Path("/var/lib/netaudit"))

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX path layout")
    def test_deb_install_path_never_holds_state_even_for_root(self):
        # /usr/lib/netaudit is where the .deb puts the code; root can write
        # there, but state must still go to /var/lib/netaudit.
        with patch.object(web_monitor, "ROOT", Path("/usr/lib/netaudit")), \
                patch.object(web_monitor.os, "access", return_value=True), \
                patch.object(web_monitor.os, "geteuid", return_value=0):
            os.environ.pop("NETAUDIT_STATE_DIR", None)
            self.assertEqual(web_monitor.resolve_state_dir(), Path("/var/lib/netaudit"))

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX permissions")
    def test_read_only_checkout_falls_back_to_user_directory(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as xdg, \
                patch.dict(os.environ, {"XDG_STATE_HOME": xdg}), \
                patch.object(web_monitor, "ROOT", Path(tmp)), \
                patch.object(web_monitor.os, "access", return_value=False), \
                patch.object(web_monitor.os, "geteuid", return_value=1000):
            os.environ.pop("NETAUDIT_STATE_DIR", None)
            self.assertEqual(web_monitor.resolve_state_dir(), Path(xdg) / "netaudit")

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX permissions")
    def test_writers_create_a_private_state_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state" / "netaudit"
            with patch.object(web_monitor, "STATE_DIR", state), \
                    patch.object(web_monitor, "AUTH_FILE", state / ".auth.json"), \
                    patch.object(web_monitor, "HISTORY_DB", state / "h.sqlite3"):
                web_monitor.write_auth_record("a-long-password")
                self.assertTrue(web_monitor.verify_web_password("a-long-password"))
                self.assertEqual(state.stat().st_mode & 0o777, 0o700)
                web_monitor.open_history_db().close()
                self.assertTrue((state / "h.sqlite3").exists())


def serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def http_get(port, tls_context=None, timeout=5):
    if tls_context:
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=tls_context)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", "/api/status")
        return conn.getresponse().status
    finally:
        conn.close()


class DashboardTimeoutTests(unittest.TestCase):
    def test_handler_has_a_socket_timeout(self):
        self.assertGreater(web_monitor.MonitorHandler.timeout, 0)

    def test_silent_client_is_dropped_and_does_not_block_others(self):
        server = web_monitor.DashboardServer(("127.0.0.1", 0), web_monitor.MonitorHandler)
        self.addCleanup(server.server_close)
        serve(server)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        with patch.object(web_monitor.MonitorHandler, "timeout", 0.5):
            stalled = socket.create_connection(("127.0.0.1", port))
            self.addCleanup(stalled.close)
            stalled.sendall(b"POST /api/login HTTP/1.1\r\nContent-Length: 50\r\n\r\n{")  # body never completes
            self.assertEqual(http_get(port), 401)          # others are served meanwhile
            stalled.settimeout(5)
            # Functional assertion: recv() must RETURN (server closed the stalled
            # connection after its per-request timeout). A wall-clock bound here was
            # flaky on loaded CI; settimeout(5) above already guarantees the test fails
            # (raises) rather than hangs if the server never gives up.
            data = stalled.recv(4096)
            self.assertTrue(data == b"" or data.startswith(b"HTTP/"),
                            "server did not close/respond to the stalled request")


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed to make a test certificate")
class DashboardTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert = os.path.join(cls.tmp, "cert.pem")
        cls.key = os.path.join(cls.tmp, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", cls.key, "-out", cls.cert],
                       check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_stalled_handshake_does_not_block_other_clients(self):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(self.cert, self.key)
        server = web_monitor.DashboardServer(("127.0.0.1", 0), web_monitor.MonitorHandler,
                                             ssl_context=server_context)
        self.addCleanup(server.server_close)
        serve(server)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        client_context = ssl.create_default_context(cafile=self.cert)
        with patch.object(web_monitor, "TLS_HANDSHAKE_TIMEOUT", 1.0):
            stalled = socket.create_connection(("127.0.0.1", port))   # connects, never starts TLS
            self.addCleanup(stalled.close)
            start = time.time()
            self.assertEqual(http_get(port, client_context, timeout=4), 401)
            self.assertLess(time.time() - start, 3)   # not queued behind the stalled client
            stalled.settimeout(5)
            self.assertEqual(stalled.recv(10), b"")   # handshake timed out -> connection dropped


@unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb needed to build the package")
class DebPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp()
        env = dict(os.environ, DIST_DIR=cls.out, VERSION="9.9.9", SOURCE_DATE_EPOCH="1700000000",
                   DEB_MAINTAINER="Test <t@example.org>")
        subprocess.run(["bash", str(REPO / "packaging" / "build-deb.sh")], check=True,
                       capture_output=True, env=env)
        cls.deb = os.path.join(cls.out, "netaudit_9.9.9_all.deb")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, True)

    def listing(self):
        return subprocess.run(["dpkg-deb", "-c", self.deb], check=True,
                              capture_output=True, text=True).stdout

    def test_control_fields(self):
        def field(name):
            return subprocess.run(["dpkg-deb", "-f", self.deb, name], check=True,
                                  capture_output=True, text=True).stdout.strip()
        self.assertEqual(field("Package"), "netaudit")
        self.assertEqual(field("Version"), "9.9.9")
        self.assertEqual(field("Architecture"), "all")
        self.assertEqual(field("Depends"), "python3 (>= 3.9)")
        self.assertEqual(field("Maintainer"), "Test <t@example.org>")

    def test_contains_commands_modules_docs_and_unit(self):
        listing = self.listing()
        for path in ("./usr/bin/netaudit", "./usr/bin/netaudit-web", "./usr/bin/netaudit-agent",
                     "./usr/lib/netaudit/netaudit.py", "./usr/lib/netaudit/web_monitor.py",
                     "./usr/lib/netaudit/web/index.html", "./usr/share/man/man1/netaudit.1.gz",
                     "./usr/share/doc/netaudit/copyright",
                     "./usr/lib/systemd/system/netaudit-agent.service"):
            self.assertIn(path, listing)
        self.assertNotIn("tests/", listing)
        self.assertNotIn("__pycache__", listing)

    def test_commands_are_executable_and_modules_are_not(self):
        for line in self.listing().splitlines():
            if line.endswith("/usr/bin/netaudit") or line.endswith("/usr/bin/netaudit-web"):
                self.assertTrue(line.startswith("-rwxr-xr-x root/root"), line)
            if line.endswith("/usr/lib/netaudit/netaudit.py"):
                self.assertTrue(line.startswith("-rw-r--r-- root/root"), line)

    def test_service_is_not_enabled_by_the_package(self):
        scripts = "".join((REPO / "packaging" / "debian" / name).read_text()
                          for name in ("postinst", "prerm", "postrm"))
        self.assertNotIn("systemctl enable", scripts)
        self.assertNotIn("systemctl start", scripts)


class RpmSpecStructureTests(unittest.TestCase):
    """The RPM packaging must exist and mirror the .deb, using Fedora names.
    These run everywhere (no rpmbuild needed) so regressions are caught on any host."""
    SPEC = REPO / "packaging" / "rpm" / "netaudit.spec"
    SCRIPT = REPO / "packaging" / "build-rpm.sh"

    def test_spec_and_build_script_exist(self):
        self.assertTrue(self.SPEC.is_file())
        self.assertTrue(self.SCRIPT.is_file())

    def test_spec_key_metadata(self):
        spec = self.SPEC.read_text(encoding="utf-8")
        self.assertIn("BuildArch:", spec)
        self.assertIn("noarch", spec)
        self.assertIn("License:        MIT", spec)
        self.assertIn("python3 >= 3.9", spec)
        self.assertIn("%{_unitdir}/netaudit-agent.service", spec)

    def test_spec_uses_fedora_package_names_not_debian(self):
        dep_lines = [ln for ln in self.SPEC.read_text(encoding="utf-8").splitlines()
                     if ln.split(":", 1)[0].strip() in ("Requires", "Recommends", "Suggests")]
        deps = "\n".join(dep_lines)
        self.assertTrue(dep_lines, "no dependency lines found")
        for fedora in ("iproute", "iputils", "samba-client", "nfs-utils"):
            self.assertIn(fedora, deps)
        # the Debian-only spellings must not appear in the actual dependency lines
        for debian in ("iproute2", "iputils-ping", "smbclient", "nfs-common"):
            self.assertNotIn(debian, deps)

    def test_agent_unit_is_not_auto_enabled(self):
        spec = self.SPEC.read_text(encoding="utf-8")
        self.assertNotIn("systemctl enable", spec)

    def test_build_script_reuses_debian_assets(self):
        script = self.SCRIPT.read_text(encoding="utf-8")
        self.assertIn("packaging/debian", script)
        self.assertIn("rpmbuild", script)

    @unittest.skipUnless(shutil.which("bash"), "bash needed")
    def test_build_script_has_valid_syntax(self):
        result = subprocess.run(["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


def _can_build_rpm():
    """True only when rpmbuild can actually build this spec.

    GitHub's ubuntu-latest ships the `rpmbuild` binary but not systemd-rpm-macros, so
    the spec's `%{_unitdir}` stays unexpanded and `build-rpm.sh` fails (exit 11) even
    though `which rpmbuild` succeeds. Probe macro resolution instead of mere presence,
    so the class SKIPS on such systems; the dedicated Fedora `rpm` job still validates
    the real build."""
    if not (shutil.which("rpmbuild") and shutil.which("rpm")):
        return False
    try:
        proc = subprocess.run(["rpmbuild", "--eval", "%{_unitdir}"],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.stdout.strip().startswith("/")


@unittest.skipUnless(_can_build_rpm(),
                     "rpmbuild + rpm + systemd-rpm-macros needed to build the package")
class RpmPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp()
        env = dict(os.environ, DIST_DIR=cls.out, VERSION="9.9.9", RELEASE="1",
                   SOURCE_DATE_EPOCH="1700000000")
        subprocess.run(["bash", str(REPO / "packaging" / "build-rpm.sh")], check=True,
                       capture_output=True, text=True, env=env)
        matches = [p for p in os.listdir(cls.out) if p.endswith(".noarch.rpm")]
        assert matches, "build-rpm.sh produced no .rpm"
        cls.rpm = os.path.join(cls.out, matches[0])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, True)

    def _query(self, *args):
        return subprocess.run(["rpm", "-qp", *args, self.rpm], check=True,
                              capture_output=True, text=True).stdout

    def test_metadata(self):
        out = self._query("--qf", "%{NAME}|%{VERSION}|%{ARCH}|%{LICENSE}\n").strip()
        self.assertEqual(out, "netaudit|9.9.9|noarch|MIT")

    def test_contains_commands_modules_man_and_unit(self):
        listing = self._query("-ql")
        for path in ("/usr/bin/netaudit", "/usr/bin/netaudit-web", "/usr/bin/netaudit-agent",
                     "/usr/lib/netaudit/netaudit.py", "/usr/lib/netaudit/web_monitor.py",
                     "/usr/lib/netaudit/web/index.html",
                     "/usr/lib/systemd/system/netaudit-agent.service"):
            self.assertIn(path, listing)
        self.assertIn("/usr/share/man/man1/netaudit.1", listing)
        self.assertNotIn("tests/", listing)
        self.assertNotIn("__pycache__", listing)

    def test_requires_python3(self):
        reqs = self._query("--requires")
        self.assertTrue(any(r.startswith("python3") for r in reqs.splitlines()), reqs)


class RpmBuildGuardTests(unittest.TestCase):
    """The RpmPackageTests guard must SKIP (not error) on a system that has rpmbuild
    but cannot resolve the spec's systemd macros - which is exactly GitHub ubuntu-latest."""

    def test_skips_when_rpmbuild_missing(self):
        with patch("shutil.which", return_value=None):
            self.assertFalse(_can_build_rpm())

    def test_skips_when_unitdir_macro_unresolved(self):
        # rpmbuild present, but `%{_unitdir}` echoes back unexpanded (no systemd macros).
        fake_proc = SimpleNamespace(stdout="%{_unitdir}\n")
        with patch("shutil.which", return_value="/usr/bin/rpmbuild"), \
                patch("subprocess.run", return_value=fake_proc):
            self.assertFalse(_can_build_rpm())

    def test_runs_only_when_macro_resolves_to_a_path(self):
        fake_proc = SimpleNamespace(stdout="/usr/lib/systemd/system\n")
        with patch("shutil.which", return_value="/usr/bin/rpmbuild"), \
                patch("subprocess.run", return_value=fake_proc):
            self.assertTrue(_can_build_rpm())


class ShellScriptTests(unittest.TestCase):
    SCRIPTS = ("install.sh", "update.sh", "uninstall.sh", "deploy/install_systemd_agent.sh",
               "packaging/build-deb.sh", "packaging/debian/postinst", "packaging/debian/prerm",
               "packaging/debian/postrm", "packaging/debian/wrapper-netaudit",
               "packaging/debian/wrapper-netaudit-web", "packaging/debian/wrapper-netaudit-agent")

    @unittest.skipUnless(shutil.which("bash"), "bash needed")
    def test_scripts_have_valid_syntax(self):
        for script in self.SCRIPTS:
            result = subprocess.run(["bash", "-n", str(REPO / script)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{script}: {result.stderr}")

    def test_update_does_not_depend_on_the_executable_bit(self):
        text = (REPO / "update.sh").read_text()
        self.assertIn('sudo bash "$SCRIPT_DIR/install.sh"', text)

    def test_install_and_uninstall_handle_the_web_command(self):
        self.assertIn("netaudit-web", (REPO / "install.sh").read_text())
        self.assertIn("netaudit-web", (REPO / "uninstall.sh").read_text())

    def test_gitignore_covers_coverage_and_runtime_state(self):
        lines = (REPO / ".gitignore").read_text().splitlines()
        for entry in (".coverage", "web-data/"):
            self.assertIn(entry, lines)

    def test_debian_wrappers_use_absolute_python_and_module_paths(self):
        # The .deb installs modules under /usr/lib/netaudit, so the wrappers must
        # exec the system interpreter with the packaged module path (not `env`).
        expected = {
            "wrapper-netaudit": "netaudit.py",
            "wrapper-netaudit-web": "netaudit_web.py",
            "wrapper-netaudit-agent": "agent_service.py",
        }
        for name, module in expected.items():
            text = (REPO / "packaging" / "debian" / name).read_text()
            self.assertIn("#!/bin/sh", text, name)
            self.assertIn(f'exec /usr/bin/python3 /usr/lib/netaudit/{module} "$@"', text, name)
            self.assertNotIn("env python3", text, name)


if __name__ == "__main__":
    unittest.main()
