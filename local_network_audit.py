"""Read-only local DNS/ARP/DHCP evidence collection."""

from __future__ import annotations

import platform
import re
import shutil
import subprocess


def command(args, timeout=8):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                check=False, shell=False, encoding="utf-8", errors="replace")
        return (result.stdout or "") + (result.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return ""


def collect_local_network():
    system = platform.system().lower()
    if system == "windows":
        resolver_text = command(["ipconfig.exe", "/all"])
        arp_text = command(["arp.exe", "-a"])
        dhcp_text = command(["ipconfig.exe", "/all"])
    else:
        resolver_text = command(["resolvectl", "status"]) if shutil.which("resolvectl") else command(["cat", "/etc/resolv.conf"])
        arp_text = command(["ip", "neigh"]) if shutil.which("ip") else command(["arp", "-a"])
        dhcp_text = ""
    resolvers = sorted(set(item.strip() for item in re.findall(r"(?:DNS Servers.*?[:]|nameserver\s+)(\s*\d{1,3}(?:\.\d{1,3}){3})", resolver_text, re.I)))
    mac_rows = []
    for line in arp_text.splitlines():
        ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
        mac = re.search(r"([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})", line, re.I)
        if ip and mac:
            mac_rows.append({"ip": ip.group(1), "mac": mac.group(1).lower().replace("-", ":")})
    dhcp_servers = sorted(set(re.findall(r"DHCP Server[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", dhcp_text, re.I)))
    return {"dns": [{"resolver": item} for item in resolvers], "arp": mac_rows,
            "dhcp": [{"server": item} for item in dhcp_servers]}

