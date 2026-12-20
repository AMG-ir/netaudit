"""Read-only local DNS/ARP/DHCP evidence collection.

Everything here is passive: it runs read-only system commands (ipconfig/arp/ip/
resolvectl) and reads lease files. It never sends packets and never changes state.
Each collector reports where its data came from so a caller can tell "no entries"
from "the tool/file was unavailable", which the previous version could not.
"""

from __future__ import annotations

import glob
import ipaddress
import platform
import re
import shutil
import subprocess
from pathlib import Path


_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_MAC = r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"

# Common dhclient / NetworkManager lease locations (Linux). Read-only.
_LEASE_GLOBS = ("/var/lib/dhclient/dhclient*.leases",
                "/var/lib/dhcp/dhclient*.leases",
                "/var/lib/NetworkManager/*.lease",
                "/run/NetworkManager/dhclient*.lease")


def command(args, timeout=8):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                check=False, shell=False, encoding="utf-8", errors="replace")
        return (result.stdout or "") + (result.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return ""


def _strip_zone(address):
    """Drop an IPv6 zone/scope id (fe80::1%eth0 -> fe80::1)."""
    return address.split("%", 1)[0].strip()


def _is_ip(token):
    """True for a valid IPv4/IPv6 literal (zone id stripped). Using ipaddress - rather
    than a hand-rolled regex - correctly accepts compressed forms like fe80::1 while
    rejecting a MAC (aa:bb:cc:dd:ee:ff), which is not a valid address."""
    try:
        ipaddress.ip_address(_strip_zone(token))
        return True
    except ValueError:
        return False


def _parse_resolvers(text):
    """Extract IPv4/IPv6 DNS servers from resolv.conf, resolvectl or ipconfig output."""
    resolvers = set()
    for line in text.splitlines():
        low = line.lower()
        if "nameserver" not in low and "dns server" not in low:
            continue
        for token in re.split(r"[\s,]+", line):
            if _is_ip(token):
                resolvers.add(_strip_zone(token))
    return sorted(resolvers)


def _parse_search_domains(text):
    domains = set()
    for line in text.splitlines():
        match = re.match(r"\s*search\s+(.+)", line, re.I)
        if match:
            for token in match.group(1).split():
                if token:
                    domains.add(token.lower())
    return sorted(domains)


def _parse_arp(text):
    """Parse `ip neigh`, `arp -a` and Windows `arp -a` into {ip, mac, interface?}.

    The MAC is located first and removed from the line before an address is searched,
    so a MAC is never mistaken for an IPv6 address. Windows prints the interface on its
    own header line; we carry it onto following rows."""
    rows = []
    seen = set()
    current_iface = None
    for line in text.splitlines():
        header = re.search(r"interface:\s*(" + _IPV4 + r")", line, re.I)
        if header:
            current_iface = header.group(1)
            continue
        mac_match = re.search(_MAC, line)
        if not mac_match:
            continue
        mac = mac_match.group(0).lower().replace("-", ":")
        rest = line[:mac_match.start()] + " " + line[mac_match.end():]
        ip = None
        for token in re.split(r"[\s,()]+", rest):
            if _is_ip(token):
                ip = _strip_zone(token)
                break
        if not ip:
            continue
        key = (ip, mac)
        if key in seen:
            continue
        seen.add(key)
        row = {"ip": ip, "mac": mac}
        dev = re.search(r"\bdev\s+(\S+)", line)
        if dev:
            row["interface"] = dev.group(1)
        elif current_iface:
            row["interface"] = current_iface
        state = re.search(r"\b(REACHABLE|STALE|DELAY|PROBE|FAILED|INCOMPLETE|permanent|dynamic|static)\b", line, re.I)
        if state:
            row["state"] = state.group(1).lower()
        rows.append(row)
    return rows


def _parse_dhcp_servers(text):
    """Windows `ipconfig /all` 'DHCP Server . . . : <ip>' (IPv4)."""
    return sorted(set(re.findall(r"DHCP Server[^:]*:\s*(" + _IPV4 + r")", text, re.I)))


def _read_linux_dhcp():
    """Best-effort Linux DHCP-server discovery from dhclient/NetworkManager lease files.

    The old code left DHCP empty on Linux. The server identifier is recorded in the
    lease (option dhcp-server-identifier); we read it from disk (no extra subprocess).
    Returns (servers, sources); both may be empty when no lease file is readable."""
    servers = set()
    sources = set()
    for pattern in _LEASE_GLOBS:
        for path in glob.glob(pattern):
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            found = re.findall(r"dhcp-server-identifier\s+(" + _IPV4 + r")", text, re.I)
            if found:
                servers.update(found)
                sources.add(path)
    return sorted(servers), sorted(sources)


def collect_local_network():
    system = platform.system().lower()
    search_domains = []
    dhcp_sources = []
    availability = {"dns": False, "arp": False, "dhcp": False}

    if system == "windows":
        net_text = command(["ipconfig.exe", "/all"])
        arp_text = command(["arp.exe", "-a"])
        resolver_text = net_text
        dhcp_text = net_text
        dhcp_servers = _parse_dhcp_servers(dhcp_text)
        availability["dhcp"] = bool(dhcp_text.strip())
    elif system == "darwin":
        # macOS: DNS resolvers come from `scutil --dns` (not resolv.conf); the neighbor
        # table from `arp -a`; the DHCP server from `ipconfig getpacket <iface>` for the
        # default interface. All read-only, best-effort.
        resolver_text = command(["scutil", "--dns"])
        arp_text = command(["arp", "-a"])
        dhcp_servers = []
        route = command(["route", "-n", "get", "default"])
        match = re.search(r"interface:\s*(\S+)", route)
        if match:
            packet = command(["ipconfig", "getpacket", match.group(1)])
            dhcp_servers = sorted(set(re.findall(
                r"server_identifier \(ip\):\s*(" + _IPV4 + r")", packet)))
        availability["dhcp"] = bool(dhcp_servers)
    else:
        if shutil.which("resolvectl"):
            resolver_text = command(["resolvectl", "status"])
        else:
            resolver_text = command(["cat", "/etc/resolv.conf"])
        if shutil.which("ip"):
            arp_text = command(["ip", "neigh"])
        else:
            arp_text = command(["arp", "-a"])
        # Linux DHCP comes from lease files, not a command, so this path keeps exactly
        # the same number of command() calls (resolver + arp) as before.
        dhcp_servers, dhcp_sources = _read_linux_dhcp()
        availability["dhcp"] = bool(dhcp_sources)
        # search domains only exist in resolv.conf
        try:
            resolv = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
            search_domains = _parse_search_domains(resolv)
        except OSError:
            search_domains = []

    resolvers = _parse_resolvers(resolver_text)
    mac_rows = _parse_arp(arp_text)
    availability["dns"] = bool(resolver_text.strip())
    availability["arp"] = bool(arp_text.strip())

    return {"dns": [{"resolver": item} for item in resolvers],
            "arp": mac_rows,
            "dhcp": [{"server": item} for item in dhcp_servers],
            "search_domains": search_domains,
            "sources": {"dhcp_leases": dhcp_sources},
            "availability": availability}
