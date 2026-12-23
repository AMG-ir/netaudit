#!/usr/bin/env python3
"""
NetAudit - scan a network, then analyze the results and report weaknesses.
Standard library only (Python 3.8+).

Phases:
  1) Host discovery   (layered TCP/ICMP/ARP probes, no root needed for TCP/ICMP)
  2) Port scan        (TCP connect; --ports all = full 1-65535 range)
  3) Service analysis (banners, TLS, HTTP headers, anonymous FTP, open Redis,
                        suspicious/backdoor-associated ports, known-CVE version
                        matching, optional single-attempt default-credential check)
  4) Report           (grouped by severity, optional JSON output)

This is a detection/enumeration tool, NOT an exploitation tool: it reports
what is open and misconfigured, it does not attempt to break in. The
optional --check-default-creds flag tries each credential pair from a short,
well-known default list EXACTLY ONCE per service - it is not a brute forcer
and will not loop through wordlists.

Only run this against networks and devices you own or are explicitly
authorized to test. Scanning other people's networks without permission is
illegal in most jurisdictions.

Examples:
  python3 netaudit.py 192.168.1.0/24
  python3 netaudit.py 192.168.1.10 --ports all --check-default-creds -o report.json
"""
# CONTINUE READING BY SECTION (search for these banner comments):
#   constants/tables  ->  scanning (TCP)  ->  UDP scanning  ->  OS fingerprinting
#   MAC/vendor lookup  ->  UPnP (SSDP)  ->  generic TLS  ->  analysis (classify /
#   version / creds / shares)  ->  helpers [ignore-spec, port-spec, local network,
#   targets, console+PDF]  ->  history/diff  ->  telegram  ->  cron  ->  HTML map
#   ->  config file  ->  main()
# One module on purpose (single-file CLI); these sections are the navigation aid.
import argparse
import csv
import errno
import ftplib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import security_audit
import endpoint_audit
import advanced_audit
from xml.sax.saxutils import escape as _xml_escape


def esc(s):
    """Escape a network-derived string before it goes into HTML or a ReportLab
    Paragraph (which interprets a small XML-like markup subset). Without this,
    a malicious banner/header/filename could inject markup into the report."""
    if s is None:
        return ""
    return _xml_escape(str(s))


QUIET = False  # set from --quiet in main(); every status/progress message below
               # goes through log() instead of log() so -q can suppress them
               # all at once for scripted/cron use (only the final report file(s)
               # you explicitly asked for via -o/--pdf/--map still get written).


_LOG_LOCK = threading.Lock()


def log(*a, **kw):
    if not QUIET:
        # Serialise output so concurrent per-host scans don't interleave partial lines.
        with _LOG_LOCK:
            print(*a, **kw)


def confirm(prompt):
    """Ask a yes/no confirmation. In a non-interactive context (cron, CI, piped
    stdin) input() raises EOFError, which previously produced a raw traceback. Exit
    with a clear instruction to pass -y instead."""
    try:
        return input(prompt).strip().lower() == "y"
    except (EOFError, KeyboardInterrupt):
        sys.exit("\n[!] No interactive terminal available for the confirmation prompt. "
                 "Re-run with -y/--yes to proceed non-interactively (only for networks you "
                 "are authorized to test).")

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

VERSION = "1.0.0"
HISTORY_FILE_DEFAULT = os.path.expanduser("~/.netaudit_history.json")

# Small embedded OUI (MAC prefix -> vendor) table covering common consumer/
# network gear. Not exhaustive - unknown prefixes just show as "Unknown".
OUI_VENDORS = {
    "00:1A:11": "Google", "F4:F5:D8": "Google", "3C:5A:B4": "Google",
    "DC:A6:32": "Raspberry Pi Foundation", "B8:27:EB": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "00:0C:29": "VMware",
    "00:1C:42": "Parallels",
    "3C:D9:2B": "Hewlett Packard", "94:57:A5": "Hewlett Packard",
    "A4:5E:60": "Apple", "F0:18:98": "Apple", "AC:DE:48": "Apple",
    "F4:5C:89": "Apple", "00:1B:63": "Apple", "DC:A9:04": "Apple",
    "E0:AC:CB": "Samsung", "5C:0A:5B": "Samsung", "8C:71:F8": "Samsung",
    "A4:08:EA": "Samsung",
    "64:66:B3": "Xiaomi", "78:11:DC": "Xiaomi", "F0:B4:29": "Xiaomi",
    "50:EC:50": "Xiaomi", "28:6C:07": "Xiaomi",
    "50:C7:BF": "TP-Link", "EC:08:6B": "TP-Link", "F4:F2:6D": "TP-Link",
    "98:DA:C4": "TP-Link", "A0:F3:C1": "TP-Link",
    "00:0B:82": "Grandstream", "00:18:0A": "D-Link", "14:D6:4D": "D-Link",
    "C0:A0:BB": "D-Link",
    "00:26:44": "Huawei", "48:46:FB": "Huawei", "00:E0:FC": "Huawei",
    "DC:D2:FC": "Huawei",
    "00:1D:D8": "Microsoft", "00:50:F2": "Microsoft", "7C:1E:52": "Microsoft",
    "00:1B:21": "Intel", "3C:97:0E": "Intel", "A4:C3:F0": "Intel",
    "B4:2E:99": "Intel",
    "00:0C:F1": "Intel", "00:1F:16": "Cisco-Linksys", "00:1A:70": "Cisco",
    "00:1B:D4": "Cisco", "00:21:D7": "Cisco",
    "B0:4E:26": "Ubiquiti", "24:A4:3C": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti", "74:83:C2": "Ubiquiti",
    "4C:5E:0C": "MikroTik", "6C:3B:6B": "MikroTik", "B8:69:F4": "MikroTik",
    "D4:CA:6D": "MikroTik", "CC:2D:E0": "MikroTik",
    "00:80:92": "Silicom", "E8:65:49": "Hikvision", "4C:BD:8F": "Hikvision",
    "28:57:BE": "Hikvision", "BC:AD:28": "Dahua",
    "9C:8E:CD": "Dahua", "00:12:17": "Cisco", "08:00:20": "Sun Microsystems",
    # --- expanded from curated OUI review (2026) ---
    "00:00:0C": "Cisco", "00:26:44": "Huawei", "10:86:F4": "Huawei", "28:45:AC": "Huawei",
    "00:03:93": "Apple", "00:05:02": "Apple", "00:0A:27": "Apple", "00:0A:95": "Apple",
    "00:0D:93": "Apple", "10:93:E9": "Apple", "10:94:BB": "Apple", "10:CF:0F": "Apple",
    "3C:1E:B5": "Apple", "FC:9C:A7": "Apple",
    "00:00:F0": "Samsung", "00:07:AB": "Samsung", "00:12:47": "Samsung", "00:16:32": "Samsung",
    "00:1A:8A": "Samsung", "00:1D:25": "Samsung", "08:21:EF": "Samsung", "1C:62:B8": "Samsung",
    "3C:20:F6": "Samsung", "D8:A3:5C": "Samsung", "E4:7C:F9": "Samsung",
    "00:0A:EB": "TP-Link", "00:14:78": "TP-Link", "00:19:E0": "TP-Link", "00:1D:0F": "TP-Link",
    "00:27:19": "TP-Link", "08:57:00": "TP-Link", "0C:4B:54": "TP-Link", "10:FE:ED": "TP-Link",
    "14:75:90": "TP-Link", "14:D8:64": "TP-Link", "14:E6:E4": "TP-Link", "1C:3B:F3": "TP-Link",
    "1C:44:19": "TP-Link", "8C:90:2D": "TP-Link", "90:9A:4A": "TP-Link", "90:AE:1B": "TP-Link",
    "00:27:22": "Ubiquiti", "04:18:D6": "Ubiquiti", "18:E8:29": "Ubiquiti", "24:5A:4C": "Ubiquiti",
    "28:70:4E": "Ubiquiti", "44:D9:E7": "Ubiquiti", "60:22:32": "Ubiquiti", "68:72:51": "Ubiquiti",
    "00:0C:42": "MikroTik", "08:55:31": "MikroTik", "18:FD:74": "MikroTik", "2C:C8:1B": "MikroTik",
    "48:8F:5A": "MikroTik", "48:A9:8A": "MikroTik", "64:D1:54": "MikroTik", "74:4D:28": "MikroTik",
    "78:9A:18": "MikroTik", "C4:AD:34": "MikroTik", "D4:01:C3": "MikroTik", "E4:8D:8C": "MikroTik",
    "F4:1E:57": "MikroTik",
    "E4:D5:8B": "Hikvision", "C8:A7:02": "Hikvision", "08:54:11": "Hikvision", "08:A1:89": "Hikvision",
    "08:CC:81": "Hikvision", "24:0F:9B": "Hikvision", "24:32:AE": "Hikvision", "F8:4D:FC": "Hikvision",
    "AC:61:1E": "DJI",
    "28:CD:C1": "Raspberry Pi Foundation", "D8:3A:DD": "Raspberry Pi Foundation",
    "2C:CF:67": "Raspberry Pi Foundation", "88:A2:9E": "Raspberry Pi Foundation",
}


def load_oui_file(path):
    """Merge an IEEE/wireshark-style OUI registry file (oui.txt) into OUI_VENDORS.

    The built-in table is a small curated subset; the full IEEE registry has tens of
    thousands of prefixes and is not embedded. Downloading IEEE's oui.txt and pointing
    NETAUDIT_OUI_FILE at it (or placing it at ~/.netaudit/oui.txt or
    /usr/share/netaudit/oui.txt) gives complete vendor coverage - offline, no network
    calls at scan time. Accepts both IEEE line formats:
        00-00-0C   (hex)        CISCO SYSTEMS, INC.
        00000C     (base 16)    CISCO SYSTEMS, INC.
    Malformed lines are skipped; existing curated entries are not overwritten.
    Returns the number of prefixes added (0 if the file is missing/unreadable)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return 0
    added = 0
    line_re = re.compile(
        r"\s*([0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}|[0-9A-Fa-f]{6})\s*"
        r"\((?:hex|base 16)\)\s*(.+)")
    for line in text.splitlines():
        match = line_re.match(line)
        if not match:
            continue
        digits = re.sub(r"[^0-9A-Fa-f]", "", match.group(1)).upper()
        if len(digits) != 6:
            continue
        prefix = ":".join(digits[i:i + 2] for i in (0, 2, 4))
        vendor = match.group(2).strip()
        if vendor and prefix not in OUI_VENDORS:
            OUI_VENDORS[prefix] = vendor
            added += 1
    return added


_OUI_LOADED = False


def _ensure_oui_loaded():
    """Load an external OUI file once, lazily, if one is configured or present.
    Opt-in and offline: does nothing unless the file exists."""
    global _OUI_LOADED
    if _OUI_LOADED:
        return
    _OUI_LOADED = True
    path = os.environ.get("NETAUDIT_OUI_FILE")
    if not path:
        home = os.path.expanduser("~")
        for candidate in (os.path.join(home, ".netaudit", "oui.txt"),
                          "/usr/share/netaudit/oui.txt"):
            if os.path.isfile(candidate):
                path = candidate
                break
    if path:
        try:
            load_oui_file(path)
        except OSError:
            pass


def mac_vendor(mac):
    _ensure_oui_loaded()
    prefix = mac.upper()[0:8]
    return OUI_VENDORS.get(prefix, "Unknown")


# Common UDP services worth checking - UDP has no handshake, so these are
# the ports where a protocol-specific probe can confirm something is there.
UDP_PROBE_PORTS = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
    123: b"\x1b" + 47 * b"\x00",   # NTP
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x70\x01\x00\x00\x02\x01\x00\x02"
         b"\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",  # SNMP v1 get
    137: b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01",
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n",
    5353: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
}
UDP_NAMES = {53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 123: "ntp",
             137: "netbios-ns", 138: "netbios-dgm", 161: "snmp", 162: "snmptrap",
             500: "ipsec-ike", 514: "syslog", 520: "rip", 1900: "upnp/ssdp",
             5353: "mdns"}

# IoT / camera / printer / network-gear ports worth flagging by name,
# in addition to the generic RISKY table above.
IOT_PORTS = {
    554: ("MEDIUM", "RTSP exposed (likely an IP camera stream)",
          "Require authentication, don't expose RTSP directly to the internet"),
    8000: ("LOW", "Alt-HTTP - often a camera/NVR web UI", "Verify what's running and set a strong password"),
    8001: ("LOW", "Alt-HTTP - often a camera/NVR web UI", "Verify what's running and set a strong password"),
    8291: ("MEDIUM", "MikroTik Winbox management port exposed",
           "Restrict Winbox access to trusted IPs/VLAN, use a strong RouterOS password"),
    34567: ("HIGH", "DVR/NVR proprietary port (common on cheap Chinese DVRs)",
            "Firewall this port; these devices have a history of serious CVEs"),
    37777: ("HIGH", "Dahua DVR/NVR proprietary port", "Firewall this port, update firmware"),
    9100: ("MEDIUM", "Raw network printer port (JetDirect) exposed",
           "Restrict to trusted VLAN; these accept raw print jobs with no auth"),
    631: ("LOW", "IPP (network printing) exposed", "Restrict to trusted network"),
    548: ("MEDIUM", "AFP (Apple file sharing) exposed", "Disable if unused, or restrict access"),
    10001: ("LOW", "Ubiquiti discovery protocol", "Normal for Ubiquiti gear on a private LAN only"),
    20000: ("MEDIUM", "DNP3 (industrial control) exposed",
            "Never expose ICS/SCADA protocols to a general LAN/internet"),
    502: ("HIGH", "Modbus (industrial control) exposed - no authentication in the protocol",
          "Isolate OT/ICS networks completely from general IT networks"),
}

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m",
          "LOW": "\033[36m", "INFO": "\033[37m", "ACCENT": "\033[1;36m",
          "SUCCESS": "\033[1;32m", "DIM": "\033[2m"}
RESET = "\033[0m"
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
    # Expanded beyond the original ~25-port list (still far short of a full
    # scanner's top-1000, but covers a meaningfully wider slice of commonly-seen services
    # - web/dev servers, directory/identity services, containers, message
    # queues, monitoring, databases, and a few frequently-targeted misc ports.
    20: "ftp-data", 79: "finger", 88: "kerberos", 119: "nntp", 179: "bgp",
    389: "ldap", 464: "kpasswd", 465: "smtps", 512: "exec", 513: "login",
    514: "shell", 515: "lpd", 543: "klogin", 544: "kshell", 587: "submission",
    593: "http-rpc-epmap", 636: "ldaps", 646: "ldp", 853: "dns-over-tls",
    873: "rsync", 902: "vmware-auth", 990: "ftps", 1080: "socks",
    1194: "openvpn", 1521: "oracle", 1720: "h323", 1935: "rtmp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm",
    2087: "whm-ssl", 2095: "webmail", 2096: "webmail-ssl", 2222: "ssh-alt",
    2375: "docker", 2376: "docker-tls", 2379: "etcd-client", 2380: "etcd-peer",
    3000: "dev-http", 3128: "squid-proxy", 3260: "iscsi", 3268: "ldap-gc",
    3269: "ldap-gc-ssl", 3690: "svn", 4369: "erlang-epmp", 4443: "https-alt2",
    4848: "glassfish-admin", 5000: "dev-http-alt", 5060: "sip", 5061: "sips",
    5222: "xmpp", 5280: "xmpp-bosh", 5357: "wsdapi", 5555: "adb",
    5601: "kibana", 5672: "amqp", 5938: "teamviewer", 5984: "couchdb",
    5985: "winrm-http", 5986: "winrm-https", 6000: "x11", 6443: "k8s-api",
    6660: "irc", 6697: "irc-ssl", 7000: "dev-http2", 7474: "neo4j",
    7547: "cwmp-tr069", 8008: "http-alt2", 8086: "influxdb", 8091: "couchbase",
    8096: "jellyfin", 8112: "deluge", 8123: "home-assistant", 8140: "puppet",
    8200: "gocd", 8333: "bitcoin", 8384: "syncthing", 8500: "consul",
    8529: "arangodb", 8545: "eth-rpc", 8834: "nessus", 8883: "mqtts",
    8888: "dev-http3", 8983: "solr", 9000: "dev-http4", 9042: "cassandra",
    9050: "tor-socks", 9090: "prometheus", 9092: "kafka", 9300: "elastic-cluster",
    9418: "git", 10000: "webmin", 10050: "zabbix-agent", 10051: "zabbix-server",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-mgmt",
    25565: "minecraft", 27015: "steam", 27018: "mongodb-shard",
    28015: "rethinkdb", 32400: "plex", 33060: "mysqlx",
}
HTTP_PORTS = {80, 8000, 8008, 8080, 2375, 3000, 5000, 5601, 5984, 6443,
              7474, 7547, 8001, 8096, 8123, 8200, 8500, 8529, 8834, 8888,
              8983, 9000, 9090, 9200, 10000, 10250, 15672, 32400}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 3269, 4443, 5061, 5986,
             6697, 8443, 8883}
# Plaintext-only protocols where an opportunistic TLS handshake is guaranteed to fail
# (and previously wasted a probe per open port). Deliberately excludes ports that can
# legitimately upgrade to TLS (ftp/imaps/smtp/mysql/postgres/redis/ldap/...), which are
# left to opportunistic detection.
NON_TLS_PORTS = {22, 21, 25, 23, 53, 69, 111, 137, 138, 139, 161, 162, 514, 1900}
PROBE_PORTS = [80, 443, 22, 445, 135, 3389, 8080, 53]

# Ports historically associated with well-known malware/RAT/backdoor families.
# A hit here is only a prompt to verify what is listening (reported as MEDIUM,
# low confidence): a port number alone never proves malware. The tool only
# reports that the port is open, it never connects as the trojan.
BACKDOOR_PORTS = {
    31337: "Back Orifice / 'elite' backdoor convention",
    12345: "NetBus",
    12346: "NetBus",
    20034: "NetBus 2 Pro",
    1337: "common backdoor/leet convention",
    1524: "classic 'ingreslock' rootshell backdoor",
    6667: "possible IRC-based botnet C2 (verify context)",
    6666: "possible trojan/C2 (verify context)",
    4444: "Metasploit default handler / common shell catcher",
    5554: "Sasser worm FTP backdoor",
    9996: "Sasser worm backdoor",
    27374: "SubSeven RAT",
    2140: "Deep Throat / Invisible FTP",
    3127: "MyDoom backdoor",
    3128: "MyDoom backdoor / open proxy (verify context, 3128 is also Squid)",
    6129: "DameWare backdoor variant",
    54321: "Back Orifice 2000",
    65535: "RC1 trojan",
}

# Minimal set of extremely common default credentials, used ONLY with
# --check-default-creds, ONLY once per service, never looped or expanded.
DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("root", "root"),
                 ("admin", ""), ("admin", "1234")]

# Coarse known-vulnerable version matching for common services.
# Not a live CVE feed - a short, static list of old/EOL versions worth flagging.
VERSION_FLAGS = [
    # (major, minor) is compared as a tuple. The old test required major == 7, so
    # 6.x and older - which are worse than 7.2 - were never flagged, and the
    # single-digit (\d) could not even read 10.x banners.
    (re.compile(r"OpenSSH_(\d+)\.(\d+)"), lambda m: (int(m.group(1)), int(m.group(2))) <= (7, 2),
     "OpenSSH 7.2 or older - check for known pre-auth and user-enum CVEs"),
    (re.compile(r"vsFTPd (\d+)\.(\d+)\.(\d+)"), lambda m: m.group(0) == "vsFTPd 2.3.4",
     "vsFTPd 2.3.4 - contains a well-known backdoor (CVE-2011-2523)"),
    (re.compile(r"ProFTPD (\d+)\.(\d+)\.(\d+)"), lambda m: tuple(map(int, m.groups())) < (1, 3, 5),
     "ProFTPD < 1.3.5 - multiple known RCEs"),
    (re.compile(r"Apache/?(\d+)\.(\d+)\.(\d+)"), lambda m: tuple(map(int, m.groups())) < (2, 4, 50),
     "Apache httpd below 2.4.50 - check against known CVEs for this version"),
    (re.compile(r"nginx/(\d+)\.(\d+)\.(\d+)"), lambda m: tuple(map(int, m.groups())) < (1, 20, 1),
     "nginx below 1.20.1 - check against known CVEs for this version"),
    (re.compile(r"Microsoft-IIS/(\d+)\.(\d+)"), lambda m: float(f"{m.group(1)}.{m.group(2)}") <= 6.0,
     "IIS 6.0 or older - end of life, check for known RCEs (e.g. CVE-2017-7269)"),
    (re.compile(r"Samba (\d+)\.(\d+)\.(\d+)"), lambda m: tuple(map(int, m.groups())) < (4, 6, 4),
     "Samba below 4.6.4 - check for SambaCry (CVE-2017-7494) and related CVEs"),
]

# port -> (severity, title, fix)
RISKY = {
    23: ("HIGH", "Telnet exposed (plaintext login)", "Disable Telnet, use SSH"),
    21: ("MEDIUM", "FTP exposed (plaintext credentials)", "Use SFTP/FTPS or restrict access"),
    445: ("MEDIUM", "SMB exposed", "Block at firewall, disable SMBv1, patch regularly"),
    139: ("MEDIUM", "NetBIOS exposed", "Disable NetBIOS over TCP/IP if not needed"),
    135: ("MEDIUM", "MSRPC exposed", "Restrict to trusted hosts via firewall"),
    3389: ("MEDIUM", "RDP exposed", "Enable NLA, use VPN/MFA, restrict source IPs"),
    5900: ("HIGH", "VNC exposed", "Tunnel through SSH/VPN, set a strong password"),
    111: ("MEDIUM", "rpcbind exposed", "Disable if NFS/NIS are not used"),
    1433: ("HIGH", "MSSQL reachable from network", "Bind to localhost/private VLAN, firewall it"),
    3306: ("HIGH", "MySQL reachable from network", "Bind to localhost/private VLAN, firewall it"),
    5432: ("HIGH", "PostgreSQL reachable from network", "Restrict listen_addresses and pg_hba.conf"),
    6379: ("HIGH", "Redis reachable from network", "Bind to localhost, enable requirepass"),
    27017: ("HIGH", "MongoDB reachable from network", "Enable auth, bind to private interface"),
    9200: ("HIGH", "Elasticsearch reachable from network", "Enable security, restrict access"),
    1723: ("LOW", "PPTP VPN (weak MS-CHAPv2)", "Migrate to WireGuard/OpenVPN/IPsec"),
    110: ("LOW", "POP3 plaintext", "Use POP3S (995)"),
    143: ("LOW", "IMAP plaintext", "Use IMAPS (993)"),
}

# Service-based risk indicators. A protocol CONFIRMED by banner/handshake evidence is
# more trustworthy than a port number, and this catches risky services running on
# non-standard ports (e.g. Redis on 6380). analyze_host only emits these when the port
# itself was not already covered by RISKY, so a standard service never gets two findings.
SERVICE_RISK = {
    "redis": ("HIGH", "Redis reachable from the network", "Bind to localhost, enable requirepass, firewall the port"),
    "mongodb": ("HIGH", "MongoDB reachable from the network", "Enable auth, bind to a private interface"),
    "elasticsearch": ("HIGH", "Elasticsearch reachable from the network", "Enable security, restrict access"),
    "memcached": ("MEDIUM", "Memcached reachable from the network", "Bind to localhost; memcached has no authentication"),
    "mysql": ("HIGH", "MySQL reachable from the network", "Bind to localhost/private VLAN, firewall it"),
    "postgres": ("HIGH", "PostgreSQL reachable from the network", "Restrict listen_addresses and pg_hba.conf"),
    "mssql": ("HIGH", "MSSQL reachable from the network", "Bind to localhost/private VLAN, firewall it"),
    "docker": ("HIGH", "Docker daemon API exposed (root-equivalent)", "Never expose 2375; use a Unix socket or TLS+auth"),
    "k8s-api": ("HIGH", "Kubernetes API server exposed", "Restrict to the private network / authenticated access"),
    "kubelet": ("HIGH", "kubelet API exposed", "Restrict kubelet to the cluster network"),
    "etcd-client": ("HIGH", "etcd exposed (often unauthenticated)", "Restrict to the cluster network; enable auth"),
    "influxdb": ("MEDIUM", "InfluxDB reachable from the network", "Enable auth and restrict access"),
    "couchdb": ("MEDIUM", "CouchDB reachable from the network", "Enable admin auth, restrict access"),
    "winrm-http": ("MEDIUM", "WinRM (HTTP) exposed", "Restrict to a management VLAN; prefer HTTPS (5986)"),
}


# ---------------------------------------------------------------- scanning
MAX_SCAN_THREADS = 512
# Upper bound on hosts scanned concurrently in the per-host phase. Combined with the
# per-host thread scaling this keeps total socket usage near --threads.
MAX_HOST_WORKERS = 16
MAX_PROBE_RETRIES = 3


def _worker_count(requested, workload, udp=False):
    """Return a bounded worker count for the current scan workload."""
    if workload <= 0:
        return 1
    limit = 50 if udp else MAX_SCAN_THREADS
    return min(max(1, requested), workload, limit)


def _probe_once(ip, port, timeout):
    timed_out = False
    closed_seen = False
    try:
        addresses = socket.getaddrinfo(ip, port, 0, socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    for family, socktype, proto, _canonname, sockaddr in addresses:
        s = socket.socket(family, socktype, proto)
        s.settimeout(timeout)
        try:
            code = s.connect_ex(sockaddr)
        except socket.timeout:
            timed_out = True
            continue
        except OSError:
            continue
        finally:
            s.close()
        if code == 0:
            return "open"
        if code in (errno.ECONNREFUSED, 111, 10061):
            # A hostname may resolve to multiple families; keep checking in
            # case IPv4 is closed while IPv6 is actually reachable.
            closed_seen = True
            continue
    if closed_seen:
        return "closed"
    return "timeout" if timed_out else None


def probe(ip, port, timeout, retries=1):
    """
    Return 'open', 'closed' (host replied with RST => host is up) or None.
    A single socket.timeout is ambiguous (could be a genuinely filtered port,
    or just a transient network blip/CPU hiccup under load) - retry once by
    default before giving up, so a flaky moment doesn't produce a false
    "closed/filtered" for a port that's actually open.
    """
    retries = min(max(0, retries), MAX_PROBE_RETRIES)
    result = _probe_once(ip, port, timeout)
    attempts = 0
    while result == "timeout" and attempts < retries:
        result = _probe_once(ip, port, timeout)
        attempts += 1
    return None if result == "timeout" else result


def ping_command(ip, timeout, platform=None):
    """
    Build one bounded ICMP echo command for this platform. The reply-wait flag
    differs: Linux `-W` is in SECONDS, while on macOS and FreeBSD `-W` is in
    MILLISECONDS (passing 1 there would mean a 1 ms wait, so every host would
    look down) and Windows `-w` is milliseconds too.
    """
    platform = platform or sys.platform
    if platform.startswith("win"):
        return ["ping", "-n", "1", "-w", str(max(100, int(timeout * 1000))), ip]
    if platform.startswith(("darwin", "freebsd")):
        return ["ping", "-c", "1", "-W", str(max(1000, int(timeout * 1000))), ip]
    return ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]


def icmp_alive(ip, timeout):
    """Return whether the host answers one bounded ICMP echo request."""
    command = ping_command(ip, timeout)
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=max(2.0, timeout + 1.0))
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def discover_host(ip, timeout, retries=1, discovery="hybrid"):
    """Return alive state plus evidence from layered TCP/ICMP/ARP discovery."""
    evidence = []
    for port in PROBE_PORTS:
        result = probe(ip, port, timeout, retries)
        if result:
            evidence.append(f"tcp/{port}:{result}")
            return True, evidence
    if discovery in ("hybrid", "thorough") and icmp_alive(ip, timeout):
        evidence.append("icmp:reply")
        return True, evidence
    if discovery == "thorough" and get_mac_for_ip(ip):
        evidence.append("arp:neighbor")
        return True, evidence
    return False, evidence


def is_alive(ip, timeout, retries=1, discovery="hybrid"):
    return discover_host(ip, timeout, retries, discovery)[0]


def scan_ports(ip, ports, timeout, threads, retries=1):
    ports = sorted(set(ports))
    with ThreadPoolExecutor(max_workers=_worker_count(threads, len(ports))) as ex:
        results = list(ex.map(lambda p: probe(ip, p, timeout, retries) == "open", ports))
    return [p for p, ok in zip(ports, results) if ok]


def grab_raw_banner(ip, port, timeout, payload=None):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if payload:
                s.sendall(payload)
            return s.recv(512)
    except OSError:
        return b""


def grab_banner(ip, port, timeout):
    raw = grab_raw_banner(ip, port, timeout)
    if not raw:
        return ""
    text = raw.decode(errors="replace").strip().splitlines()
    if not text:
        return ""
    line = text[0][:160]
    printable = sum(char.isprintable() or char.isspace() for char in line)
    return line if printable / max(1, len(line)) >= 0.75 else ""


def _raw_first_line(raw):
    """First non-empty line of a raw response, bounded; '' when there is none."""
    lines = raw.decode(errors="replace").strip().splitlines()
    return lines[0][:160] if lines else ""


# Declarative, read-only service probes. Each port maps to (payload, matcher, evidence):
#   payload  : bytes sent first to make the service reveal itself (None = it greets on
#              its own). Only benign protocol handshakes - never an exploit or a
#              credential attempt (this tool is detection-only).
#   matcher  : predicate on the raw response bytes; True confirms the protocol.
#   evidence : a fixed string, a callable(raw)->str, or None to return the raw first
#              line (for text protocols whose banner IS the evidence).
# Adding support for a new "silent" service = adding one row here (extensibility).
SERVICE_PROBES = {
    6379:  (b"PING\r\n",
            lambda r: r.startswith(b"+PONG") or r.startswith(b"-NOAUTH"), None),
    11211: (b"version\r\n", lambda r: r.startswith(b"VERSION"), None),
    9200:  (b"GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            lambda r: r.startswith(b"HTTP/"), None),
    3389:  (b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00",
            lambda r: r.startswith(b"\x03\x00"), "RDP X.224 negotiation response"),
    1883:  (b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x0a\x00\x00",
            lambda r: r.startswith(b"\x20"), "MQTT CONNACK response"),
    5432:  (b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
            lambda r: r[:1] in (b"S", b"N"),
            lambda r: f"PostgreSQL SSL negotiation response ({r[:1].decode(errors='replace')})"),
    5672:  (b"AMQP\x00\x00\x09\x01", lambda r: len(r) >= 8, "AMQP protocol response"),
}


def probe_service_signature(ip, port, timeout):
    """Confirm selected services with a harmless, protocol-specific request.
    Driven by the declarative SERVICE_PROBES registry - add a row to extend."""
    if port == 3306:  # MySQL greets unprompted; parse protocol+version from the packet
        raw = grab_raw_banner(ip, port, timeout)
        if len(raw) > 5 and raw[4] in (0x0a, 0x0b):
            version = raw[5:].split(b"\x00", 1)[0].decode(errors="replace")[:80]
            return f"MySQL handshake protocol={raw[4]} version={version}"
        return ""
    spec = SERVICE_PROBES.get(port)
    if spec is None:
        return ""
    payload, matcher, evidence = spec
    try:
        raw = grab_raw_banner(ip, port, timeout, payload)
        if not matcher(raw):
            return ""
        if evidence is None:
            # A banner of only CRLF/whitespace strips to "" and "".splitlines() is [],
            # so indexing [0] raised IndexError and aborted the whole scan - guard it.
            return _raw_first_line(raw)
        return evidence(raw) if callable(evidence) else evidence
    except OSError:
        return ""


# ------------------------------------------------------------ UDP scanning
def describe_udp_response(port, payload):
    """Turn a UDP response into bounded, protocol-specific evidence."""
    if port in (53, 5353) and len(payload) >= 12:
        flags = int.from_bytes(payload[2:4], "big")
        if flags & 0x8000:
            return f"DNS response received (rcode={flags & 0x000f}, bytes={len(payload)})"
    if port == 123 and len(payload) >= 48:
        mode = payload[0] & 0x07
        version = (payload[0] >> 3) & 0x07
        return f"NTP response received (version={version}, mode={mode}, bytes={len(payload)})"
    if port == 161 and payload.startswith(b"\x30"):
        return f"SNMP BER response received (bytes={len(payload)})"
    if port == 137 and len(payload) >= 12:
        return f"NetBIOS name-service response received (bytes={len(payload)})"
    if port == 1900:
        text = payload.decode(errors="replace")
        server = re.search(r"^SERVER:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        return "SSDP response received" + (f" ({server.group(1).strip()})" if server else "")
    return f"UDP response received (bytes={len(payload)})"


def build_udp_probe(port):
    """Build a fresh probe and return (payload, correlation-token)."""
    if port in (53, 5353):
        transaction_id = os.urandom(2)
        base = UDP_PROBE_PORTS[port]
        return transaction_id + base[2:], transaction_id
    return UDP_PROBE_PORTS.get(port, b"\x00"), None


def udp_probe_detail(ip, port, timeout, retries=1):
    """
    Return (state, evidence) for a UDP probe.
    UDP has no handshake: a response (any payload) is a strong 'open' signal;
    silence is inconclusive (could be open+not-listening-for-this-probe, or
    filtered); an ICMP port-unreachable (seen as ConnectionRefusedError on a
    connected UDP socket) means closed.
    """
    retries = min(max(0, retries), MAX_PROBE_RETRIES)
    last_evidence = "No response; port may be filtered or service may ignore this probe"
    for _ in range(retries + 1):
        payload, correlation = build_udp_probe(port)
        try:
            addresses = socket.getaddrinfo(ip, port, 0, socket.SOCK_DGRAM)
        except socket.gaierror:
            return None, "Could not resolve target"
        for family, socktype, proto, _canonname, sockaddr in addresses:
            s = socket.socket(family, socktype, proto)
            s.settimeout(timeout)
            try:
                s.connect(sockaddr)
                s.send(payload)
                payload = s.recv(2048)
                if correlation and payload[:2] != correlation:
                    last_evidence = "Ignored unrelated or stale DNS response"
                    continue
                return True, describe_udp_response(port, payload)
            except socket.timeout:
                last_evidence = "No response; port may be filtered or service may ignore this probe"
                continue
            except ConnectionRefusedError:
                return False, "ICMP port-unreachable indicated UDP port is closed"
            except OSError:
                last_evidence = "Socket error while probing UDP service"
                continue
            finally:
                s.close()
    return None, last_evidence


def udp_probe(ip, port, timeout, retries=1):
    return udp_probe_detail(ip, port, timeout, retries)[0]


def scan_udp_results(ip, ports, timeout, threads, retries=1):
    ports = sorted(set(ports))
    with ThreadPoolExecutor(max_workers=_worker_count(threads, len(ports), udp=True)) as ex:
        results = list(ex.map(
            lambda p: udp_probe_detail(ip, p, timeout * 2, retries), ports
        ))
    return {p: {"state": "open" if ok is True else "closed" if ok is False else "filtered",
                "evidence": evidence}
            for p, (ok, evidence) in zip(ports, results)}


def scan_udp_ports_detailed(ip, ports, timeout, threads, retries=1):
    return {port: result["evidence"] for port, result in
            scan_udp_results(ip, ports, timeout, threads, retries).items()
            if result["state"] == "open"}


def scan_udp_ports(ip, ports, timeout, threads, retries=1):
    return sorted(scan_udp_ports_detailed(ip, ports, timeout, threads, retries))


# ------------------------------------------------------- OS fingerprinting
def os_guess_from_ttl(ttl):
    """Infer the likely *initial* TTL (and OS family) from an observed TTL by rounding
    up to the nearest of 64/128/255 and estimating hop loss. Returns
    (initial_ttl, hops, family, label) or None when out of range.

    More accurate than raw ranges because it models TTL decrement: every router
    lowers TTL by one, so a Linux host 4 hops away reports 60, which still maps to an
    initial of 64 (unix), not to a different OS."""
    if not isinstance(ttl, int) or ttl <= 0 or ttl > 255:
        return None
    for initial, family, label in (
        (64, "unix", "Linux/Unix/macOS"),
        (128, "windows", "Windows"),
        (255, "network", "Network device (router/switch/firewall)"),
    ):
        if ttl <= initial:
            return initial, initial - ttl, family, label
    return None


def os_hint_from_banners(services):
    """A concrete, higher-confidence OS signal than TTL: many service banners name
    their platform. Returns (label, confidence) or None. Only unambiguous tokens are
    matched, to avoid false positives."""
    if not services:
        return None
    text = " ".join(str(s.get("banner", "")) for s in services.values()
                    if isinstance(s, dict)).lower()
    if not text:
        return None
    if "microsoft" in text or "iis/" in text or "iis " in text or "windows" in text:
        return ("Windows", "medium (service banner)")
    if "ubuntu" in text or "debian" in text or "gnu/linux" in text or "linux" in text:
        return ("Linux", "medium (service banner)")
    if "cisco-ios" in text or "cisco ios" in text:
        return ("Cisco IOS (network device)", "medium (service banner)")
    return None


def os_fingerprint_ttl(ip, timeout, services=None):
    """
    OS guess for a host. Prefers concrete service-banner evidence (e.g. 'Ubuntu',
    'IIS', 'Cisco IOS') over the weak TTL heuristic, and falls back to a
    hop-normalized TTL guess. Needs the system 'ping' binary for the TTL part; if
    neither source yields anything, returns None.
    """
    result = {}
    ttl = None
    try:
        r = subprocess.run(ping_command(ip, timeout), capture_output=True, text=True,
                           timeout=timeout + 3)
        m = re.search(r"[Tt][Tt][Ll]=(\d+)", r.stdout)
        if m:
            ttl = int(m.group(1))
    except (OSError, subprocess.SubprocessError):
        ttl = None
    if ttl is not None:
        inferred = os_guess_from_ttl(ttl)
        if inferred:
            initial, hops, family, label = inferred
            result = {"ttl": ttl, "initial_ttl": initial, "hops_estimate": hops,
                      "family": family, "guess": label,
                      "confidence": "low (TTL heuristic only)", "method": "ttl"}
    hint = os_hint_from_banners(services)
    if hint:
        label, conf = hint
        # Banner evidence is stronger than TTL; keep any observed TTL for context.
        result["guess"] = label
        result["confidence"] = conf
        result["method"] = "banner"
        result.setdefault("ttl", ttl)
    return result or None


# --------------------------------------------------------- MAC/vendor lookup
def get_mac_for_ip(ip):
    """Read the OS ARP/neighbor table for this IP's MAC. Only works for hosts
    on the same local link (ARP doesn't cross routers)."""
    candidates = []
    if sys.platform.startswith("linux"):
        candidates = [["ip", "neigh", "show", ip]]
    elif sys.platform == "darwin":
        candidates = [["arp", "-n", ip]]
    elif sys.platform.startswith("win"):
        candidates = [["arp", "-a", ip]]
    for cmd in candidates:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        except Exception:
            continue
        m = re.search(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", r.stdout)
        if m:
            return m.group(0).replace("-", ":").upper()
    return None


# ------------------------------------------------------------- UPnP (SSDP)
def check_upnp(ip, timeout, add):
    """Send an SSDP M-SEARCH directly to this host's port 1900 and see if it answers."""
    try:
        addresses = socket.getaddrinfo(ip, 1900, 0, socket.SOCK_DGRAM)
    except socket.gaierror:
        return None
    for family, socktype, proto, _canonname, sockaddr in addresses:
        s = socket.socket(family, socktype, proto)
        s.settimeout(timeout)
        try:
            s.sendto(UDP_PROBE_PORTS[1900], sockaddr)
            data, _ = s.recvfrom(2048)
            text = data.decode(errors="replace")
            server = ""
            m = re.search(r"SERVER:\s*(.+)", text, re.IGNORECASE)
            if m:
                server = m.group(1).strip()
            add("MEDIUM", 1900, f"UPnP/SSDP responds - device can be auto-discovered and possibly "
                                 f"reconfigured by any device on the LAN" + (f" ({server})" if server else ""),
                "Disable UPnP on routers/IoT devices unless strictly required")
            return server
        except (socket.timeout, OSError):
            continue
        finally:
            s.close()
    return None


# --------------------------------------------------------------- generic TLS
def port_speaks_tls(ip, port, timeout):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s):
            return True
    except (OSError, ssl.SSLError):
        return False


# ---------------------------------------------------------------- analysis
def check_http(ip, port, tls, timeout, add):
    conn = None
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "NetAudit/1.0"})
        r = conn.getresponse()
        raw_headers = r.getheaders()
        headers = {k.lower(): v for k, v in raw_headers}
        # Keep every Set-Cookie (the dict above collapses duplicates to the last one).
        set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
        body = r.read(2048).decode(errors="replace")
        status = r.status
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None
    finally:
        # Close on every path (including a mid-request exception) so a failing HTTP
        # probe does not leak one connected socket per port.
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


    server = headers.get("server", "")
    if re.search(r"\d+\.\d+", server):
        add("LOW", port, f"Server header discloses version: {server}",
            "Hide version info (ServerTokens Prod / server_tokens off)")
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        add("LOW", port, "Missing clickjacking protection (X-Frame-Options / CSP)",
            "Add X-Frame-Options: DENY or CSP frame-ancestors")
    if "x-content-type-options" not in headers:
        add("LOW", port, "Missing X-Content-Type-Options header", "Add X-Content-Type-Options: nosniff")
    if tls and "strict-transport-security" not in headers:
        add("LOW", port, "Missing HSTS header", "Add Strict-Transport-Security")
    for cookie in set_cookies:
        # Inspect only the attributes (after the first ';'), not the name/value, so a
        # value containing the word "secure" cannot produce a false negative.
        attrs = cookie.split(";", 1)[1].lower() if ";" in cookie else ""
        name = cookie.split("=", 1)[0].strip()
        if "httponly" not in attrs:
            add("LOW", port, f"Session cookie '{name}' lacks HttpOnly",
                "Set the HttpOnly flag so scripts cannot read the cookie")
        if tls and "secure" not in attrs:
            add("LOW", port, f"Session cookie '{name}' lacks the Secure flag",
                "Set Secure so the cookie is only sent over HTTPS")
    if not tls and port == 80 and status not in (301, 302, 307, 308):
        add("LOW", port, "Site served over plain HTTP without redirect to HTTPS",
            "Redirect HTTP to HTTPS")
    if "<title>Index of /" in body or "Directory listing for" in body:
        add("MEDIUM", port, "Directory listing enabled", "Disable autoindex / directory browsing")
    return server


def describe_cert_expiry(days):
    """Map remaining certificate lifetime (in days) to a finding tuple
    (severity, title, fix), or None when healthy. A negative value means the cert is
    ALREADY expired and must be reported as such, not as 'expires in -12 days'."""
    if days < 0:
        return ("HIGH", f"TLS certificate EXPIRED {int(abs(days))} day(s) ago",
                "Renew the certificate immediately")
    if days < 30:
        return ("MEDIUM", f"TLS certificate expires in {int(days)} days",
                "Renew the certificate")
    return None


def check_tls(ip, port, timeout, add):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s) as ss:
            ver = ss.version()
    except Exception:
        return False
    if ver in ("SSLv3", "TLSv1", "TLSv1.1"):
        add("HIGH", port, f"Deprecated protocol negotiated: {ver}", "Allow only TLS 1.2+")

    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False  # chain/expiry only; hostname is an IP here
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx2.wrap_socket(s) as ss:
            cert = ss.getpeercert()
            days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
            finding = describe_cert_expiry(days)
            if finding:
                add(finding[0], port, finding[1], finding[2])
    except ssl.SSLCertVerificationError as e:
        add("MEDIUM", port, f"TLS certificate not trusted: {e.verify_message}",
            "Install a valid certificate (e.g. Let's Encrypt) or fix the chain")
    except (ssl.SSLError, OSError, ValueError, KeyError):
        # Best-effort certificate inspection. SSLCertVerificationError is handled
        # above; a reset/timeout/missing-notAfter here just means "could not inspect
        # the cert" and must never abort the scan.
        pass
    return True


def check_ftp_anon(ip, port, timeout, add, shares):
    ftp = None
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=timeout)
        ftp.login()  # anonymous
        add("HIGH", port, "FTP allows anonymous login", "Disable anonymous access")
        try:
            names = ftp.nlst()
        except (OSError, ftplib.Error, EOFError, ValueError):
            names = []
        # Record the finding/share BEFORE quit(): many FTP servers drop the control
        # connection on QUIT, and an exception there must not lose the confirmed
        # anonymous-access evidence. (The finally block still closes the socket.)
        shares.append({
            "type": "ftp", "address": f"ftp://{ip}:{port}/",
            "auth": "anonymous (no password)", "files": names[:200],
        })
        if names:
            add("HIGH", port, f"Anonymous FTP exposes {len(names)} item(s) at ftp://{ip}:{port}/",
                "Disable anonymous access or restrict the exposed directory")
        try:
            ftp.quit()
        except (OSError, ftplib.Error, EOFError, ValueError):
            pass
    except (OSError, ftplib.Error, EOFError, ValueError):
        # Anonymous-FTP probe is best-effort: any protocol/network failure simply
        # means "anonymous login could not be confirmed", never a scan abort.
        pass
    finally:
        # The common path is login() raising error_perm (anonymous rejected); without
        # this the connected socket leaks once per open-FTP host. close() is idempotent
        # after quit(), so the success path is unaffected.
        if ftp is not None:
            try:
                ftp.close()
            except OSError:
                pass


_sp = subprocess
_TOOL_WARNED = set()


# tool binary -> {package manager: package name}
_TOOL_PACKAGES = {
    "smbclient": {"apt": "smbclient", "dnf": "samba-client", "yum": "samba-client",
                  "pacman": "smbclient", "zypper": "samba-client", "apk": "samba-client"},
    "showmount": {"apt": "nfs-common", "dnf": "nfs-utils", "yum": "nfs-utils",
                  "pacman": "nfs-utils", "zypper": "nfs-client", "apk": "nfs-utils"},
}
_PKG_MANAGERS = [  # (binary, install args, needs-update-first)
    ("apt-get", ["install", "-y"], True),
    ("apt", ["install", "-y"], True),
    ("dnf", ["install", "-y"], False),
    ("yum", ["install", "-y"], False),
    ("pacman", ["-S", "--noconfirm"], False),
    ("zypper", ["install", "-y"], False),
    ("apk", ["add"], False),
]


def _detect_pkg_manager():
    for binary, args, needs_update in _PKG_MANAGERS:
        if shutil.which(binary):
            key = "apt" if binary in ("apt-get", "apt") else binary
            return binary, args, needs_update, key
    return None


def _auto_install(name):
    mgr = _detect_pkg_manager()
    if not mgr:
        log(f"[!] No supported package manager found - can't auto-install '{name}'.")
        return False
    binary, args, needs_update, key = mgr
    package = _TOOL_PACKAGES.get(name, {}).get(key)
    if not package:
        log(f"[!] Don't know the package name for '{name}' on this system.")
        return False

    # `id` may not exist (e.g. Windows) - treat a failed lookup as "not root" rather
    # than crashing the whole auto-install path.
    try:
        is_root = _sp.run(["id", "-u"], capture_output=True, text=True).stdout.strip() == "0"
    except OSError:
        is_root = False
    prefix = [] if is_root else ["sudo"]
    log(f"[*] Installing '{package}' (provides {name}) via {binary} - this needs root privileges...")
    try:
        if needs_update:
            _sp.run(prefix + [binary, "update"], timeout=120)
        r = _sp.run(prefix + [binary] + args + [package], timeout=180)
    except Exception as e:
        log(f"[!] Install failed: {e}")
        return False
    if r.returncode == 0 and shutil.which(name):
        log(f"[+] '{name}' installed successfully.")
        return True
    log(f"[!] Could not install '{name}' automatically (exit code {r.returncode}).")
    return False


def _tool_available(name, auto_install=False):
    if shutil.which(name):
        return True
    if auto_install:
        if _auto_install(name):
            return True
    if name not in _TOOL_WARNED:
        _TOOL_WARNED.add(name)
        pkg_hint = "smbclient" if name == "smbclient" else "nfs-common"
        log(f"[!] '{name}' not found on this system - {name}-based share discovery will be skipped. "
              f"Install it manually (e.g. 'apt install {pkg_hint}') or rerun with "
              f"--auto-install-tools.")
    return False


def check_smb_shares(ip, timeout, add, shares, auto_install=False):
    if not _tool_available("smbclient", auto_install):
        return
    try:
        # No protocol downgrade: let smbclient negotiate its normal (modern) default.
        # If a server only speaks legacy SMB1, that itself is worth flagging separately -
        # we do not force SMB1 just to make enumeration succeed.
        r = _sp.run(["smbclient", "-L", f"//{ip}", "-N", "-g"],
                    capture_output=True, text=True, timeout=timeout + 5)
    except Exception:
        return
    names = []
    for line in r.stdout.splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] == "Disk":
            names.append(parts[1])
    if not names:
        return
    add("MEDIUM", 445, f"SMB server lists {len(names)} share(s) without credentials "
                        f"({', '.join(names[:10])})",
        "Require authentication for share enumeration; restrict guest access")
    for name in names:
        if name.upper() in ("IPC$", "PRINT$"):
            continue
        try:
            lr = _sp.run(["smbclient", f"//{ip}/{name}", "-N", "-c", "ls"],
                        capture_output=True, text=True, timeout=timeout + 5)
        except Exception:
            continue
        if lr.returncode != 0 or "NT_STATUS" in lr.stdout:
            continue  # needs auth, not open
        files = []
        for line in lr.stdout.splitlines():
            m = re.match(r"\s*(.+?)\s+[ADHSRN]*\s+\d+\s+\w{3}\s+\w{3}", line)
            if m and m.group(1).strip() not in (".", ".."):
                files.append(m.group(1).strip())
        shares.append({
            "type": "smb", "address": f"\\\\{ip}\\{name}",
            "auth": "anonymous/guest (no password)", "files": files[:200],
        })
        add("CRITICAL", 445, f"SMB share '\\\\{ip}\\{name}' is readable WITHOUT authentication"
                              f" ({len(files)} item(s) listed)",
            "Require authentication, remove guest/anonymous access to this share")


def check_nfs_shares(ip, timeout, add, shares, auto_install=False):
    if not _tool_available("showmount", auto_install):
        return
    try:
        r = _sp.run(["showmount", "-e", ip], capture_output=True, text=True, timeout=timeout + 5)
    except Exception:
        return
    if r.returncode != 0:
        return
    exports = []
    for line in r.stdout.splitlines()[1:]:
        parts = line.split()
        if parts:
            exports.append(parts[0])
    if not exports:
        return
    # showmount only proves the export LIST is visible without auth - it does NOT prove
    # the export is actually mountable or readable (that depends on host-based ACLs in
    # /etc/exports, which we have not tested). Wording kept accurate to that limit.
    add("MEDIUM", 2049, f"NFS advertises {len(exports)} export path(s) to anyone who asks "
                         f"({', '.join(exports[:10])}) - mountability was not tested",
        "Restrict exports to specific trusted hosts in /etc/exports; "
        "don't rely on obscurity of path names")
    for path in exports:
        shares.append({
            "type": "nfs", "address": f"{ip}:{path}",
            "auth": "export visible via showmount (mount access not verified)", "files": [],
        })


def check_redis(ip, port, timeout, add):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"PING\r\n")
            if s.recv(64).startswith(b"+PONG"):
                add("CRITICAL", port, "Redis accepts commands WITHOUT authentication",
                    "Set requirepass, bind to localhost, firewall the port")
    except OSError:
        pass


def check_version_flags(banner, add, port):
    for pattern, is_bad, note in VERSION_FLAGS:
        m = pattern.search(banner)
        if m and is_bad(m):
            add("HIGH", port, f"Known-weak version detected: {banner}", note)


def _http_status(ip, port, tls, timeout, headers=None):
    conn = None
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers=headers or {})
        r = conn.getresponse()
        r.read(1)
        return r.status
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def check_default_creds_http(ip, port, tls, timeout, add):
    """
    Single attempt per credential pair via HTTP Basic Auth. No looping/brute force.
    Only reports success if: (1) an unauthenticated request is actually challenged
    with 401 (proving Basic Auth is in effect here), AND (2) a credentialed
    request then returns 200. Any other status (403, 404, a non-401 baseline,
    etc.) is correctly NOT treated as a successful login.
    """
    import base64
    baseline = _http_status(ip, port, tls, timeout)
    if baseline != 401:
        return  # this endpoint isn't using HTTP Basic Auth at all - nothing to "accept"
    for user, pwd in DEFAULT_CREDS:
        token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        status = _http_status(ip, port, tls, timeout, {"Authorization": f"Basic {token}"})
        if status == 200:
            add("CRITICAL", port, f"HTTP Basic Auth accepted default credential '{user}:{pwd}'",
                "Change the default password immediately", "HIGH",
                "Unauthenticated request returned 401 and the credentialed request returned 200")
            return


def check_default_creds_ftp(ip, port, timeout, add):
    """Try each default credential pair once, stopping as soon as the server stops cooperating.

    Only a clean "login rejected" reply (ftplib.error_perm, e.g. 530) means "try the
    next pair". Anything else - connection refused, timeout, a dropped connection, a
    4xx "too many connections"/rate-limit reply - ends the check instead of repeating
    the same failure for every pair (which also risks locking accounts).
    """
    for user, pwd in DEFAULT_CREDS:
        ftp = ftplib.FTP()
        try:
            try:
                ftp.connect(ip, port, timeout=timeout)
            except (ftplib.Error, OSError, EOFError):
                return  # unreachable, refused, or an unusable greeting: nothing to test
            try:
                ftp.login(user, pwd)
            except ftplib.error_perm:
                continue  # this pair was rejected; try the next one
            except (ftplib.Error, OSError, EOFError):
                return  # dropped or throttled mid-login: stop rather than keep trying
            # Report the finding before the polite QUIT, which can itself fail.
            add("CRITICAL", port, f"FTP accepted default credential '{user}:{pwd}'",
                "Change the default password immediately", "HIGH",
                "The FTP server accepted the credential pair")
            return
        finally:
            try:
                ftp.close()
            except (OSError, ftplib.Error, EOFError):
                pass  # best-effort close; the finding is already recorded


def service_metadata(service, confidence, evidence, method):
    result = {"service": service, "confidence": confidence,
              "evidence": evidence, "method": method}
    patterns = (
        (r"OpenSSH[_ ]([0-9][^\s,;]*)", "OpenSSH"),
        (r"[Dd]ropbear[ _,]v?([0-9][^\s,;]*)", "Dropbear"),
        (r"(vsFTPd)\s+([0-9][^\s]*)", "vsFTPd"),
        (r"(ProFTPD)\s+([0-9][^\s]*)", "ProFTPD"),
        (r"(Apache-Coyote/)([0-9][^\s]*)", "Tomcat"),
        (r"(Apache(?:/|\s+httpd/))([0-9][^\s]*)", "Apache"),
        (r"(nginx/)([0-9][^\s]*)", "nginx"),
        (r"(lighttpd/)([0-9][^\s]*)", "lighttpd"),
        (r"(?:HAProxy/|haproxy/)([0-9][^\s]*)", "HAProxy"),
        (r"(Microsoft-IIS/)([0-9][^\s]*)", "Microsoft IIS"),
        (r"redis_version:([0-9][^\s]*)", "Redis"),
        (r"MySQL handshake protocol=\d+ version=([^\s]+)", "MySQL"),
        (r"PostgreSQL\s+([0-9][^\s,]*)", "PostgreSQL"),
        (r"(?:OpenLDAP\s+)?slapd\s+([0-9][^\s]*)", "OpenLDAP"),
    )
    for pattern, product in patterns:
        match = re.search(pattern, evidence, re.IGNORECASE)
        if match:
            result["product"] = product
            result["version"] = match.groups()[-1]
            break
    return result


def classify_service(port, banner, tls_detected=False, http_detected=False,
                     http_over_tls=False):
    """Classify an open port using protocol evidence and return service metadata."""
    name = COMMON_PORTS.get(port, "unknown")
    if http_detected:
        return service_metadata(
            "https" if http_over_tls else "http", "HIGH",
            "HTTP response received" + (
                " over a successful TLS handshake" if http_over_tls else ""
            ), "http-response")
    if banner.startswith("SSH-"):
        return service_metadata("ssh", "HIGH", f"SSH banner: {banner}", "ssh-banner")
    signature = banner.lower()
    # memcached greets with "VERSION <ver>" at the very start. Anchoring it (rather than
    # matching 'version' anywhere) stops banners that merely contain the word - e.g.
    # "VMware Authentication Daemon Version 1.10" - from being misread as memcached.
    if signature.startswith("version "):
        return service_metadata("memcached", "HIGH",
                                f"Protocol signature: {banner}", "protocol-signature")
    signature_services = (
        (("vmware authentication daemon", "vmware"), "vmware-auth"),
        (("http/1.0", "http/1.1"), "http"),
        (("ftp", "vsftpd", "proftpd"), "ftp"),
        (("smtp", "esmtp"), "smtp"),
        (("+ok", "pop3"), "pop3"),
        (("* ok", "imap"), "imap"),
        (("+pong", "-noauth", "redis_version"), "redis"),
        (("mysql handshake",), "mysql"),
        (("rdp x.224",), "rdp"),
        (("mqtt connack",), "mqtt"),
        (("postgresql ssl",), "postgres"),
        (("amqp protocol",), "amqp"),
        (("rtsp/",), "rtsp"),
        (("rfb 00",), "vnc"),
        (("sip/2.0",), "sip"),
        (("apache-coyote", "tomcat"), "tomcat"),
        (("haproxy",), "haproxy"),
    )
    for markers, service_name in signature_services:
        if any(marker in signature for marker in markers):
            return service_metadata(service_name, "HIGH",
                                    f"Protocol signature: {banner}", "protocol-signature")
    if tls_detected:
        # A TLS handshake on a port that maps to a known TLS-wrapped service is
        # reported as that service (ldaps/smtps/imaps/pop3s/sips/mqtts/...), not a
        # generic 'tls' - otherwise the specific protocol is silently lost.
        if name != "unknown":
            return service_metadata(name, "HIGH",
                                    "TLS handshake succeeded on a known secure service port",
                                    "tls-handshake")
        return service_metadata("tls", "HIGH", "TLS handshake succeeded", "tls-handshake")
    if banner:
        return service_metadata(name, "MEDIUM", f"Service banner: {banner}", "service-banner")
    return service_metadata(name, "LOW",
                            f"TCP port {port} is open; protocol was not confirmed",
                            "port-mapping")


def analyze_host(ip, open_ports, timeout, check_creds=False, check_shares=False,
                  auto_install=False, do_check_upnp=False):
    findings, services, shares = [], {}, []

    def add(sev, port, title, fix, confidence="MEDIUM", evidence=None):
        finding = {"severity": sev, "port": port, "title": title, "fix": fix,
                   "confidence": confidence}
        if evidence:
            finding["evidence"] = evidence
        findings.append(finding)

    if check_shares:
        if 445 in open_ports or 139 in open_ports:
            check_smb_shares(ip, timeout, add, shares, auto_install)
        if 2049 in open_ports or 111 in open_ports:
            check_nfs_shares(ip, timeout, add, shares, auto_install)

    if do_check_upnp:
        check_upnp(ip, timeout, add)

    for port in open_ports:
        name = COMMON_PORTS.get(port, "unknown")
        banner = ""
        if port not in HTTP_PORTS and port not in TLS_PORTS:
            banner = grab_banner(ip, port, timeout)
        if not banner:
            banner = probe_service_signature(ip, port, timeout)

        if port in BACKDOOR_PORTS:
            # A port number alone never proves malware - many of these are also used
            # legitimately (4444 is a common dev/test port, 6667 is plain IRC, etc).
            # Flag it as something to verify, not a confirmed compromise.
            add("MEDIUM", port,
                f"Suspicious port exposure - historically associated with {BACKDOOR_PORTS[port]}. "
                f"This is NOT proof of infection, only a prompt to verify what's actually listening.",
                "Check which process owns this port (e.g. 'ss -lntp' / 'lsof -i') before assuming malware",
                "LOW", f"Only TCP port {port} was observed open; no malware identification was performed")

        if port in RISKY:
            add(RISKY[port][0], port, RISKY[port][1], RISKY[port][2],
                "MEDIUM", f"TCP port {port} is open")
        if port in IOT_PORTS:
            add(IOT_PORTS[port][0], port, IOT_PORTS[port][1], IOT_PORTS[port][2],
                "MEDIUM", f"TCP port {port} is open")

        tls_detected = False
        http_detected = False
        http_over_tls = False

        # Opportunistic TLS detection on ports we don't already treat as TLS -
        # catches HTTPS/other TLS services running on nonstandard ports. Skip well-known
        # plaintext-only protocols (telnet/DNS/TFTP/RPC/NetBIOS/SNMP/syslog/SSDP): a TLS
        # handshake there always fails and just wastes time per open port.
        if (port not in TLS_PORTS and port not in NON_TLS_PORTS
                and port_speaks_tls(ip, port, timeout)):
            tls_detected = check_tls(ip, port, timeout, add)
            if port in HTTP_PORTS or port not in COMMON_PORTS:
                # check_http returns the Server header (the banner). Keep it: the old
                # code collapsed the result to a bare boolean, so https detected on a
                # nonstandard port lost its banner and check_version_flags never ran -
                # contradicting what CHANGELOG/README claim about version detection.
                http_banner = check_http(ip, port, True, timeout, add)
                http_detected = http_banner is not None
                if http_banner:
                    banner = http_banner
                http_over_tls = http_detected

        if banner.startswith("SSH-"):
            if banner.startswith("SSH-1."):
                add("CRITICAL", port, "SSH protocol version 1 supported", "Allow only SSH-2",
                    "HIGH", f"SSH banner: {banner}")
            m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
            # 7.2 and older are already reported as HIGH by VERSION_FLAGS; this generic
            # note covers 7.3-7.9 only, so one banner never gets two findings.
            if m and (7, 2) < (int(m.group(1)), int(m.group(2))) < (8, 0):
                add("MEDIUM", port, f"Old OpenSSH version ({banner}) - verify patch level",
                    "Update OpenSSH (distros may backport fixes, so verify)",
                    "HIGH", f"SSH banner: {banner}")
        if port == 21:
            check_ftp_anon(ip, port, timeout, add, shares)
            if check_creds:
                check_default_creds_ftp(ip, port, timeout, add)
        if port == 6379:
            check_redis(ip, port, timeout, add)
        if port in HTTP_PORTS and not tls_detected:
            # A port that already answered the opportunistic TLS probe above (e.g. HTTPS
            # on 8080/6443) must NOT be re-probed as plain HTTP here - that overwrote the
            # TLS result and the server banner, silently downgrading https to http.
            nb = check_http(ip, port, False, timeout, add)
            http_detected = nb is not None
            # Keep a banner already obtained from the active protocol probe; a transient
            # plain-HTTP failure must not wipe confirmed evidence and downgrade the port.
            banner = nb or banner
            http_over_tls = False
            if check_creds:
                check_default_creds_http(ip, port, False, timeout, add)
        if port in TLS_PORTS:
            tls_detected = check_tls(ip, port, timeout, add)
            if port in (443, 8443):
                banner = check_http(ip, port, True, timeout, add)
                http_detected = banner is not None
                http_over_tls = http_detected
                if check_creds:
                    check_default_creds_http(ip, port, True, timeout, add)

        if banner:
            check_version_flags(banner, add, port)

        service = classify_service(port, banner or "", tls_detected, http_detected, http_over_tls)
        services[port] = {"banner": banner or "", **service}
        # Service-based risk indicator: a protocol confirmed by evidence is trustworthy
        # even on a non-standard port. Skipped when the port already carries a RISKY
        # finding, so a standard service is never reported twice.
        svc = service.get("service")
        if svc in SERVICE_RISK and port not in RISKY and service.get("confidence") == "HIGH":
            sev, rtitle, rfix = SERVICE_RISK[svc]
            add(sev, port, rtitle, rfix, "HIGH",
                f"{svc} confirmed by protocol evidence on port {port}")

    if len(open_ports) > 15:
        add("MEDIUM", None, f"{len(open_ports)} open ports - host may lack firewall filtering",
            "Close unused services and enable a host firewall", "MEDIUM",
            f"{len(open_ports)} TCP ports were observed open")
    return services, findings, shares


# ---------------------------------------------------------------- helpers
class IgnoreSpecError(ValueError):
    pass


# - ignore-spec parsing (-p/--ignore) ------------------------------------
def parse_ignore_spec(spec):
    """
    Parse --ignore into (global_ports, host_ports):
      global_ports: set of ints - ignore this port's findings on ANY host.
      host_ports:   set of (ip, port) tuples - ignore only on that specific host.
    Raises IgnoreSpecError with a clear message on malformed entries, same
    spirit as parse_ports - no bare tracebacks for a typo'd flag value.
    """
    global_ports, host_ports = set(), set()
    for entry in spec.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if ":" in entry:
            ip, _, port_str = entry.rpartition(":")
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                raise IgnoreSpecError(f"'{entry}' - '{port_str}' is not a valid port number")
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise IgnoreSpecError(f"'{entry}' - '{ip}' is not a valid IP address")
            host_ports.add((ip, int(port_str)))
        else:
            if not entry.isdigit() or not (1 <= int(entry) <= 65535):
                raise IgnoreSpecError(f"'{entry}' is not a valid port number (use 'PORT' or 'IP:PORT')")
            global_ports.add(int(entry))
    return global_ports, host_ports


def apply_ignore_filter(findings, ip, global_ports, host_ports):
    """Drop findings whose port matches an ignore rule for this host. A finding
    with port=None (e.g. the 'too many open ports' summary finding) is never
    matched by a port-based ignore rule, so it always survives the filter."""
    return [f for f in findings
            if f["port"] is None
            or (f["port"] not in global_ports and (ip, f["port"]) not in host_ports)]


def ignore_predicate(global_ports, host_ports):
    """Return f(ip, port) -> bool for the same rules apply_ignore_filter uses, or None if empty.

    Lets later stages that add findings (the --audit pass) honour --ignore too.
    """
    if not global_ports and not host_ports:
        return None
    return lambda ip, port: port in global_ports or (ip, port) in host_ports


class PortSpecError(ValueError):
    pass


# - port-spec parsing ----------------------------------------------------
def parse_ports(spec):
    """
    Parse a port spec ('common', 'all', '22,80,443', '1-1024'), raising a clear
    PortSpecError on malformed input (e.g. '22,80,abc', '1-1024-2000', '80,',
    or anything out of the 1-65535 range) instead of letting a bare ValueError
    with a raw traceback reach the user.
    """
    if spec == "common":
        return sorted(COMMON_PORTS)
    if spec == "all":
        return list(range(1, 65536))

    ports = set()
    parts = [p for p in spec.split(",")]
    for part in parts:
        part = part.strip()
        if not part:
            raise PortSpecError(f"Empty port entry in '{spec}' (check for stray/trailing commas)")
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise PortSpecError(f"Malformed port range '{part}' in '{spec}' "
                                     f"(expected exactly one '-', e.g. '1-1024')")
            a_str, b_str = (b.strip() for b in bounds)
            if not (a_str.isdigit() and b_str.isdigit()):
                raise PortSpecError(f"Malformed port range '{part}' in '{spec}' "
                                     f"(both sides must be numbers)")
            a, b = int(a_str), int(b_str)
            if a > b:
                raise PortSpecError(f"Invalid port range '{part}' - start ({a}) is after end ({b})")
            if not (1 <= a <= 65535 and 1 <= b <= 65535):
                raise PortSpecError(f"Port range '{part}' is out of the valid 1-65535 range")
            ports.update(range(a, b + 1))
        else:
            if not part.isdigit():
                raise PortSpecError(f"'{part}' in '{spec}' is not a valid port number")
            p = int(part)
            if not (1 <= p <= 65535):
                raise PortSpecError(f"Port {p} is out of the valid 1-65535 range")
            ports.add(p)
    return sorted(ports)


# - local network / interface detection ---------------------------------
def detect_local_ip():
    """Find this machine's LAN IP, preferring IPv4 and falling back to IPv6."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet actually sent for UDP
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            try:
                infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6)
                for info in infos:
                    address = info[4][0]
                    if not address.startswith("::1"):
                        return address
            except OSError:
                return None
            return None
    finally:
        s.close()


def _netmask_to_prefix(mask):
    """
    ipaddress.ip_network already validates dotted-decimal netmasks are
    contiguous (e.g. 255.255.255.0 is fine, 255.0.255.0 is rejected). The
    previous fallback bypassed that check with naive bit-counting, which
    would silently accept a discontiguous/corrupt mask and compute a
    prefix length that doesn't actually match it. No fallback now - an
    invalid mask correctly returns None instead of a wrong-but-plausible number.
    """
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}", strict=False).prefixlen
    except ValueError:
        return None


def _exact_network_linux(ip):
    import subprocess
    try:
        out = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"],
                              capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return None
    for line in out.splitlines():
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m and m.group(1) == ip:
            return str(ipaddress.ip_network(f"{ip}/{m.group(2)}", strict=False))
    return None


def _exact_network_bsd_mac(ip):
    import subprocess
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return None
    # Require a non-digit boundary after the IP (space, newline, end of string) so
    # "192.168.1.1" doesn't match inside "192.168.1.10" and pick the wrong adapter.
    ip_pattern = re.compile(rf"inet {re.escape(ip)}(?!\d)")
    for block in out.split("\n\n"):
        if ip_pattern.search(block):
            m = re.search(r"netmask (0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", block)
            if m:
                mask = m.group(1)
                if mask.startswith("0x"):
                    mask = socket.inet_ntoa(int(mask, 16).to_bytes(4, "big"))
                prefix = _netmask_to_prefix(mask)
                if prefix is not None:
                    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    return None


def _exact_network_windows(ip):
    import subprocess
    try:
        out = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return None
    blocks = re.split(r"\r?\n\r?\n", out)
    # Word-boundary match on digits, not a plain substring check: "192.168.1.1" in
    # "192.168.1.10" would otherwise match, which could silently pick the wrong
    # adapter's block and report a netmask that doesn't belong to this host's IP.
    ip_pattern = re.compile(rf"(?<!\d){re.escape(ip)}(?!\d)")
    for block in blocks:
        if ip_pattern.search(block):
            m = re.search(r"Subnet Mask[^\d]*(\d+\.\d+\.\d+\.\d+)", block)
            if m:
                prefix = _netmask_to_prefix(m.group(1))
                if prefix is not None:
                    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    return None


def detect_local_network():
    """
    Return this host's EXACT local subnet (real netmask from the OS), not a guess.
    Returns (cidr_or_None, ip_or_None).
    """
    ip = detect_local_ip()
    if not ip or ip.startswith("127."):
        return None, None

    if ":" in ip:
        # IPv6 prefix discovery is platform-specific. Prefer the native
        # interface tools when available; /128 is a safe fallback that avoids
        # accidentally expanding an unknown IPv6 range.
        if sys.platform.startswith("linux"):
            try:
                out = subprocess.run(["ip", "-o", "-f", "inet6", "addr", "show"],
                                     capture_output=True, text=True, timeout=3).stdout
                for line in out.splitlines():
                    match = re.search(r"inet6\s+([^\s]+)/([0-9]+)", line)
                    if match and match.group(1).split("%")[0].lower() == ip.split("%")[0].lower():
                        return str(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False)), ip
            except (OSError, subprocess.SubprocessError, ValueError, IndexError):
                # Could not read the IPv6 interface table (no `ip` binary, parse
                # error): fall back to the /128 host route below.
                pass
        return f"{ip}/128", ip

    net = None
    if sys.platform.startswith("linux"):
        net = _exact_network_linux(ip)
    elif sys.platform == "darwin" or sys.platform.startswith(("freebsd", "openbsd", "netbsd")):
        net = _exact_network_bsd_mac(ip)
    elif sys.platform.startswith("win"):
        net = _exact_network_windows(ip)

    return net, ip


def list_local_interfaces():
    """
    List every non-loopback IPv4 interface as (iface_name, ip, cidr).
    Linux only for now (via 'ip addr') - this is what lets us disambiguate
    when multiple interfaces are up at once (e.g. Wi-Fi + Ethernet + a VPN
    tun/wg interface), instead of detect_local_ip()'s UDP-connect trick
    silently picking whichever one the OS routing table prefers (which can
    easily be the VPN, not the LAN you actually want to scan).
    On macOS/Windows this returns [] - callers fall back to the existing
    single-IP detect_local_network() there (a known, documented limitation,
    not a silent bug: multi-interface disambiguation just isn't implemented
    for those platforms yet).
    """
    if not sys.platform.startswith("linux"):
        return []
    try:
        out = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"],
                              capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return []
    results = []
    for line in out.splitlines():
        m = re.search(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if not m:
            continue
        iface, ip, prefix = m.group(1), m.group(2), m.group(3)
        if iface == "lo" or ip.startswith("127."):
            continue
        results.append((iface, ip, str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))))
    return results


class TargetTooLargeError(Exception):
    pass


class IPv6NotSupportedError(ValueError):
    pass


# - target resolution & expansion --------------------------------------
def resolve_target(target):
    """
    Resolve a single target spec (IP, hostname, or CIDR) WITHOUT enumerating
    any individual addresses. Returns (kind, value):
      kind == "network": value is an IPv4Network or IPv6Network
      kind == "host":    value is a single resolved IPv4/IPv6 address string

    This split (resolve -> count -> expand, see target_host_count() and
    expand_target() below) exists so callers can check a size limit using
    cheap arithmetic (ipaddress.num_addresses is O(1)) BEFORE paying the cost
    of actually materializing every address into a list. Enumerating first
    and checking the limit after - which is what a single combined
    parse_targets(..., max_hosts=None) call per target used to do when
    building a combined total across multiple targets - means a huge range
    (e.g. one /0 slipped in among several small ones) still fully allocates
    before anything rejects it.

    Both IPv4 and IPv6 are supported. Socket creation is family-neutral and
    uses getaddrinfo so hostnames with either A or AAAA records can be scanned.
    """
    if target is None or not str(target).strip():
        # An empty target would otherwise resolve to the local machine via
        # getaddrinfo(""), silently scanning localhost.
        raise ValueError("empty target")
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        try:
            infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC)
            return "host", infos[0][4][0]
        except socket.gaierror as e:
            raise ValueError(f"Could not resolve '{target}': {e}")
    return "network", net


def target_host_count(resolved):
    """O(1) address count for a resolve_target() result - never enumerates."""
    kind, value = resolved
    if kind == "host":
        return 1
    net = value
    if net.version == 6:
        # IPv6 has no broadcast address. ipaddress.hosts() excludes only the
        # subnet-router anycast address for networks larger than /127.
        return net.num_addresses if net.num_addresses <= 2 else net.num_addresses - 1
    return net.num_addresses if net.num_addresses <= 2 else net.num_addresses - 2


def expand_target(resolved):
    """
    Materialize a resolve_target() result into a list of IP strings.
    Only call this AFTER any size check against target_host_count() has
    already passed - this is the expensive part for a large network.
    """
    kind, value = resolved
    if kind == "host":
        return [value]
    net = value
    return [str(h) for h in net.hosts()] or [str(net.network_address)]


def parse_targets(target, max_hosts=4096):
    """
    Resolve + size-check + expand a SINGLE target (IP, hostname, or CIDR)
    into a list of IPs, in that order - the check always happens before the
    expensive expansion. max_hosts guards against accidentally expanding
    something like a /8 (16M+ addresses) into a Python list and exhausting
    memory/time; pass None to disable the guard entirely.

    For checking a COMBINED limit across multiple targets at once (e.g. the
    CLI's --max-hosts), don't call this per target with max_hosts=None and
    sum the results - that still expands each one in full before you can
    react. Use resolve_target() + target_host_count() to sum sizes first,
    then expand_target() only once the total is known to be within limits
    (see main()'s target-handling code for the pattern).
    """
    resolved = resolve_target(target)
    count = target_host_count(resolved)
    if max_hosts is not None and count > max_hosts:
        raise TargetTooLargeError(
            f"{target} expands to {count} addresses, which is over the safety limit "
            f"of {max_hosts}. Use a smaller CIDR, or pass --max-hosts to raise the limit "
            f"(e.g. --max-hosts {count})."
        )
    return expand_target(resolved)


# - console color + PDF report -----------------------------------------
def paint(sev, text):
    return f"{COLORS[sev]}{text}{RESET}" if USE_COLOR else text


def _ensure_reportlab(auto_install=False):
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        pass
    if not auto_install:
        log("[!] 'reportlab' (needed for --pdf) is not installed. "
              "Install it with: pip install reportlab --break-system-packages "
              "or rerun with --auto-install-tools.")
        return False
    # Note: --break-system-packages installs into the system Python directly,
    # which can in theory conflict with OS-managed packages. A venv would be
    # the cleaner choice, but this function targets whatever interpreter is
    # already running the script, so it can't silently switch to one. If you'd
    # rather isolate this, run NetAudit from your own venv and skip --auto-install-tools
    # for this package - 'pip install reportlab' inside that venv is enough.
    log("[*] Installing 'reportlab' via pip (into the current Python environment)...")
    for cmd in (
        [sys.executable, "-m", "pip", "install", "--break-system-packages", "-q", "reportlab"],
        [sys.executable, "-m", "pip", "install", "-q", "reportlab"],
    ):
        try:
            r = _sp.run(cmd, timeout=120)
            if r.returncode == 0:
                try:
                    import reportlab  # noqa: F401
                    log("[+] 'reportlab' installed successfully.")
                    return True
                except ImportError:
                    continue
        except Exception:
            continue
    log("[!] Could not install 'reportlab' automatically.")
    return False


def build_pdf_report(report, path):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                     TableStyle, PageBreak, HRFlowable)
    from reportlab.lib.enums import TA_CENTER

    SEV_HEX = {
        "CRITICAL": "#b00020", "HIGH": "#e05d00", "MEDIUM": "#d9a400",
        "LOW": "#0a7ea4", "INFO": "#6b7280",
    }
    SEV_COLOR = {k: colors.HexColor(v) for k, v in SEV_HEX.items()}
    DARK = colors.HexColor("#1a1a2e")
    LIGHT_BG = colors.HexColor("#f5f5f7")

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleBig", parent=styles["Title"], fontSize=26,
                                  textColor=DARK, spaceAfter=4)
    subtitle_style = ParagraphStyle("Subtitle", parent=styles["Normal"], fontSize=12,
                                     textColor=colors.HexColor("#555555"), alignment=TA_CENTER)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=DARK, spaceBefore=16, spaceAfter=6)
    h3 = ParagraphStyle("H3", parent=styles["Heading3"], textColor=DARK, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("BodySmall", parent=styles["Normal"], fontSize=9, leading=12)
    fix_style = ParagraphStyle("Fix", parent=body, textColor=colors.HexColor("#1b5e20"))

    doc = SimpleDocTemplate(path, pagesize=A4,
                             topMargin=20 * mm, bottomMargin=18 * mm,
                             leftMargin=16 * mm, rightMargin=16 * mm)
    story = []

    # ---- Cover ----
    story.append(Spacer(1, 50))
    # No emoji here: ReportLab's built-in fonts (Helvetica etc.) don't reliably
    # cover emoji glyphs, so this could render as a missing-glyph box or blank
    # on some environments. Plain text only, to keep PDF rendering reliable.
    story.append(Paragraph("NetAudit Security Report", title_style))
    story.append(Paragraph(f"Target: {esc(report['target'])}", subtitle_style))
    story.append(Paragraph(f"Generated: {esc(report['started'])}", subtitle_style))
    story.append(Spacer(1, 24))

    totals = {s: 0 for s in SEV_ORDER}
    for h in report["hosts"]:
        for f in h["findings"]:
            totals[f["severity"]] += 1
    total_findings = sum(totals.values())

    summary_cells = []
    for sev in SEV_ORDER:
        if totals[sev] == 0:
            continue
        summary_cells.append([Paragraph(f"<b>{totals[sev]}</b>", ParagraphStyle(
            "Num", fontSize=20, textColor=colors.white, alignment=TA_CENTER)),
            Paragraph(sev, ParagraphStyle("Lbl", fontSize=8, textColor=colors.white,
                                           alignment=TA_CENTER))])
    if summary_cells:
        row = [[c[0] for c in summary_cells], [c[1] for c in summary_cells]]
        t = Table(row, colWidths=[28 * mm] * len(summary_cells), rowHeights=[16 * mm, 8 * mm])
        active_sevs = [s for s in SEV_ORDER if totals[s] > 0]
        style_cmds = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                      ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                      ("TOPPADDING", (0, 0), (-1, -1), 4),
                      ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        for i, sev in enumerate(active_sevs):
            style_cmds.append(("BACKGROUND", (i, 0), (i, 1), SEV_COLOR[sev]))
        t.setStyle(TableStyle(style_cmds))
        story.append(t)

    story.append(Spacer(1, 10))
    hosts_up = len(report["hosts"])
    story.append(Paragraph(
        f"Hosts scanned: <b>{report['scanned']}</b> &nbsp;|&nbsp; Hosts up: <b>{hosts_up}</b> "
        f"&nbsp;|&nbsp; Total findings: <b>{total_findings}</b>",
        ParagraphStyle("Stat", parent=styles["Normal"], alignment=TA_CENTER, spaceBefore=10)))
    story.append(Spacer(1, 30))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#dddddd")))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "This report lists what is reachable on the scanned network and why it matters. "
        "Each finding includes a plain-language fix. Generated by NetAudit "
        "(detection/enumeration only - no exploitation was performed).",
        ParagraphStyle("Disclaimer", parent=styles["Normal"], fontSize=9,
                        textColor=colors.HexColor("#777777"), alignment=TA_CENTER)))
    story.append(PageBreak())

    # ---- Table of contents (simple host list) ----
    story.append(Paragraph("Hosts Overview", h2))
    toc_data = [["Host", "Open Ports", "Findings", "Shares"]]
    for h in report["hosts"]:
        toc_data.append([esc(h["ip"]), str(len(h["services"])), str(len(h["findings"])),
                          str(len(h.get("shares", [])))])
    toc_table = Table(toc_data, colWidths=[55 * mm, 35 * mm, 35 * mm, 35 * mm])
    toc_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(toc_table)
    story.append(PageBreak())

    # ---- Per-host detail ----
    for h in report["hosts"]:
        host_title = f"Host: {esc(h['ip'])}"
        if h.get("mac"):
            host_title += f"  —  {esc(h.get('vendor', mac_vendor(h['mac'])))} ({esc(h['mac'])})"
        story.append(Paragraph(host_title, h2))
        if h.get("os_guess"):
            g = h["os_guess"]
            ttl_txt = g["ttl"] if g.get("ttl") is not None else "n/a"
            story.append(Paragraph(
                f"OS guess: {esc(g['guess'])} "
                f"(method: {esc(g.get('method', 'ttl'))}, TTL {ttl_txt}, "
                f"confidence: {esc(g['confidence'])})", body))
        if h.get("udp_ports"):
            story.append(Paragraph(
                f"UDP open: {', '.join(str(p) + ' (' + UDP_NAMES.get(p, '?') + ')' for p in h['udp_ports'])}",
                body))

        if h["services"]:
            svc_rows = [["Port", "Service", "Confidence", "Banner"]]
            for port, svc in sorted(h["services"].items()):
                svc_rows.append([str(port), esc(svc["service"]), esc(svc.get("confidence", "-")),
                                  esc((svc["banner"] or "-")[:60])])
            svc_table = Table(svc_rows, colWidths=[18 * mm, 30 * mm, 27 * mm, 85 * mm])
            svc_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e5e5")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(svc_table)
        else:
            story.append(Paragraph("No open ports found.", body))

        if h["findings"]:
            story.append(Paragraph("Findings", h3))
            sorted_findings = sorted(h["findings"], key=lambda x: SEV_ORDER.index(x["severity"]))
            for f in sorted_findings:
                where = f" (port {f['port']})" if f["port"] else ""
                # Titles/fixes can embed network-derived text (banners, headers, share
                # names); escape the whole string before it reaches ReportLab's markup.
                sev_badge = Paragraph(
                    f'<font color="{SEV_HEX[f["severity"]]}"><b>[{f["severity"]}]</b></font>'
                    f' [{esc(f.get("confidence", "MEDIUM"))}] {esc(f["title"])}{esc(where)}', body)
                fix_line = Paragraph(f"<b>Fix:</b> {esc(f['fix'])}", fix_style)
                evidence_line = Paragraph(
                    f"<b>Evidence:</b> {esc(f.get('evidence', 'Not recorded'))}", body)
                row_table = Table([[sev_badge], [fix_line], [evidence_line]], colWidths=[160 * mm])
                row_table.setStyle(TableStyle([
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LINEBEFORE", (0, 0), (0, -1), 2.5, SEV_COLOR[f["severity"]]),
                    ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
                ]))
                story.append(row_table)
                story.append(Spacer(1, 4))

        if h.get("shares"):
            story.append(Paragraph("Open Shares", h3))
            for sh in h["shares"]:
                files_preview = esc(", ".join(sh["files"][:12])) if sh["files"] else "(listing not captured)"
                more = f" (+{len(sh['files']) - 12} more)" if len(sh["files"]) > 12 else ""
                txt = (f"<b>{esc(sh['type'].upper())}</b> — {esc(sh['address'])}<br/>"
                       f"Auth: {esc(sh['auth'])}<br/>Files: {files_preview}{more}")
                p = Paragraph(txt, body)
                t = Table([[p]], colWidths=[160 * mm])
                t.setStyle(TableStyle([
                    ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#7c3aed")),
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f3ecfd")),
                ]))
                story.append(t)
                story.append(Spacer(1, 4))

        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#eeeeee")))

    def _footer(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.setFillColor(colors.HexColor("#999999"))
        canvas_obj.drawString(16 * mm, 10 * mm, "NetAudit - detection only, no exploitation performed")
        canvas_obj.drawRightString(A4[0] - 16 * mm, 10 * mm, f"Page {doc_obj.page}")
        canvas_obj.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)


# ------------------------------------------------------------- history/diff
def load_history(path):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Valid JSON that is not an object ([] / null / 42) is treated as corrupt here:
        # returning it as-is would crash the next diff/update with AttributeError.
        if not isinstance(data, dict):
            log(f"[!] History file {path} is not a JSON object; starting fresh.")
            return {}
        return data
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
        # Corrupt (not merely missing) history: save a copy before returning {},
        # otherwise the next save_history() overwrites it and the user's data is
        # lost with no trace. Warn so it is not silent.
        try:
            backup = f"{path}.corrupt-{int(time.time())}"
            shutil.copy2(path, backup)
            log(f"[!] History file {path} is corrupt; kept a copy at {backup} and starting fresh.")
        except OSError:
            log(f"[!] History file {path} is corrupt and could not be backed up; starting fresh.")
        return {}
    except OSError:
        return {}


def save_history(path, history):
    """
    Write the history atomically: the JSON goes to a temporary file in the same
    directory, is flushed to disk, and then replaces the real file in a single
    step. A crash, a full disk or a Ctrl-C mid-write therefore leaves the old
    history intact instead of a truncated file (which load_history would read
    as "no history" and the next save would then overwrite).
    """
    import tempfile
    target = os.path.realpath(path)  # keep a symlinked history file a symlink
    directory = os.path.dirname(target) or "."
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=".netaudit_history.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, target)
        temporary = None
        return True
    except (OSError, TypeError, ValueError) as e:
        log(f"[!] Could not save scan history to {path}: {e}")
        return False
    finally:
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def history_scope_key(raw_targets):
    """
    History is kept PER scan scope (the exact set of target specifiers given),
    not globally. Without this, scanning 192.168.1.0/24 today and 10.0.0.0/24
    tomorrow would make every host in the first network show up as "down" when
    it's really just outside the second scan's range entirely.
    """
    return ",".join(sorted(raw_targets))


def diff_against_history(report, history, scope):
    """
    Compare this run's open ports per host against the last recorded scan
    WITHIN THE SAME SCOPE ONLY. Returns a list of dicts with:
      ip, new_ports, closed_ports, first_seen, host_down, back_online.
    - host_down: previously seen (and considered up) in this scope, not seen this run.
      This means "not observed in this scan", not a certainty the device is
      actually offline - it could also be a transient network blip.
    - back_online: was marked down in a previous run of this same scope, and has
      now responded again - reported as its own distinct event, not folded into
      first_seen or a plain port diff.
    """
    scope_hist = history.get(scope, {})
    changes = []
    seen_ips = set()
    for h in report["hosts"]:
        seen_ips.add(h["ip"])
        prev = scope_hist.get(h["ip"])
        cur_ports = set(h["services"].keys())
        if prev is None:
            # No baseline yet: old_ports is empty so security_audit treats this as
            # "first observation" rather than flagging every port as newly opened.
            changes.append({"ip": h["ip"], "new_ports": sorted(cur_ports), "closed_ports": [],
                            "old_ports": [], "first_seen": True, "host_down": False, "back_online": False})
            continue
        prev_ports = set(prev.get("ports", []))
        new_ports = sorted(cur_ports - prev_ports)
        closed_ports = sorted(prev_ports - cur_ports)
        # old_ports is the baseline the change-detection pass needs; without it the
        # "Newly observed network service" finding could never fire from a real scan.
        was_down = prev.get("down", False)
        if was_down:
            changes.append({"ip": h["ip"], "new_ports": new_ports, "closed_ports": [],
                            "old_ports": sorted(prev_ports),
                            "first_seen": False, "host_down": False, "back_online": True})
        elif new_ports or closed_ports:
            changes.append({"ip": h["ip"], "new_ports": new_ports, "closed_ports": closed_ports,
                            "old_ports": sorted(prev_ports),
                            "first_seen": False, "host_down": False, "back_online": False})

    for ip, prev in scope_hist.items():
        if ip not in seen_ips and not prev.get("down"):
            changes.append({"ip": ip, "new_ports": [], "closed_ports": [], "old_ports": [],
                            "first_seen": False, "host_down": True, "back_online": False})
    return changes


def update_history(history, report, scope):
    scope_hist = history.setdefault(scope, {})
    seen_ips = {h["ip"] for h in report["hosts"]}
    for h in report["hosts"]:
        scope_hist[h["ip"]] = {"ports": sorted(h["services"].keys()),
                                "last_seen": report["started"], "down": False}
    # Mark previously-known hosts in THIS SCOPE that didn't respond this time as
    # down ("not observed this run"), instead of silently leaving stale "up"
    # state forever - and never touches hosts that belong to a different scope.
    for ip, prev in scope_hist.items():
        if ip not in seen_ips:
            prev["down"] = True
    return history


# ---------------------------------------------------------------- telegram
def send_telegram(token, chat_id, text):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:4000]}).encode()
    try:
        req = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception as e:
        # Some exception types (e.g. URLError wrapping the request) can include
        # the full request URL in their string form, which would leak the bot
        # token into logs/terminal scrollback. Mask it defensively before printing.
        msg = str(e).replace(token, "***REDACTED***")
        log(f"[!] Telegram notification failed: {msg}")
        return False


def summarize_for_notification(report, changes):
    totals = {s: 0 for s in SEV_ORDER}
    for h in report["hosts"]:
        for f in h["findings"]:
            totals[f["severity"]] += 1
    lines = [f"NetAudit scan of {report['target']} - {report['started']}",
             f"Hosts up: {len(report['hosts'])}/{report['scanned']}"]
    lines += [f"{s}: {n}" for s, n in totals.items() if n]
    if changes:
        lines.append("\nChanges since last scan of this scope:")
        for c in changes[:10]:
            if c["host_down"]:
                lines.append(f"  NOT SEEN {c['ip']} - did not respond this scan")
            elif c["back_online"]:
                lines.append(f"  BACK ONLINE {c['ip']} - ports: {c['new_ports'] or 'none'}")
            elif c["first_seen"]:
                lines.append(f"  NEW HOST {c['ip']} - ports: {c['new_ports']}")
            else:
                if c["new_ports"]:
                    lines.append(f"  {c['ip']}: NEW open ports {c['new_ports']}")
                if c["closed_ports"]:
                    lines.append(f"  {c['ip']}: closed ports {c['closed_ports']}")
    return "\n".join(lines)


# -------------------------------------------------------------------- cron
def build_cron_args(args):
    """
    The CLI arguments a scheduled run needs to behave like the run that
    installed it (--install-cron itself, -y, and Telegram credentials are
    handled separately by the caller).
    """
    cron_args = []
    if args.targets:
        cron_args.extend(args.targets)
    cron_args += ["--profile", args.profile, "-p", args.ports, "-t", str(args.threads),
                  "--timeout", str(args.timeout),
                  "--retries", str(args.retries),
                  "--discovery", args.discovery,
                  "--max-hosts", str(args.max_hosts),
                  "--min-severity", args.min_severity]
    if args.prefix:
        cron_args += ["--prefix", str(args.prefix)]
    if args.ignore:
        # Without this, findings you already reviewed and accepted would come
        # back in every scheduled run.
        cron_args += ["--ignore", args.ignore]
    if args.quiet:
        cron_args.append("--quiet")
    if args.skip_discovery:
        cron_args.append("--skip-discovery")
    if args.check_default_creds:
        cron_args.append("--check-default-creds")
    if args.check_shares:
        cron_args.append("--check-shares")
    if args.udp:
        cron_args += ["--udp", "--udp-ports", args.udp_ports]
    if args.check_upnp:
        cron_args.append("--check-upnp")
    if args.fingerprint_os:
        cron_args.append("--fingerprint-os")
    if args.mac_lookup:
        cron_args.append("--mac-lookup")
    if args.audit:
        cron_args.append("--audit")
    if args.history:
        cron_args += ["--history", "--history-file", args.history_file]
    if args.output:
        cron_args += ["-o", args.output]
    if args.csv:
        cron_args += ["--csv", "--csv-output", args.csv_output]
    if args.sarif:
        cron_args += ["--sarif", "--sarif-output", args.sarif_output]
    if args.pdf:
        cron_args += ["--pdf", "--pdf-output", args.pdf_output]
    if args.map:
        cron_args += ["--map", "--map-output", args.map_output]
    if args.auto_install_tools:
        cron_args.append("--auto-install-tools")
    return cron_args


def install_cron(schedule, script_args):
    import shlex
    script_path = os.path.abspath(sys.argv[0])
    # Every arg is shell-quoted individually - without this, an arg containing
    # spaces or shell metacharacters (e.g. a CIDR list, a config path with
    # spaces) would corrupt the crontab line or let characters be interpreted
    # by the shell cron invokes.
    quoted_args = " ".join(shlex.quote(a) for a in script_args)
    cmd_line = f"{schedule} {shlex.quote(sys.executable)} {shlex.quote(script_path)} {quoted_args} -y"
    try:
        current = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10)
        existing = current.stdout if current.returncode == 0 else ""
    except Exception as e:
        log(f"[!] Could not read crontab: {e}")
        return False
    if cmd_line in existing:
        log("[*] This exact cron entry already exists.")
        return True
    new_crontab = existing.rstrip("\n") + ("\n" if existing.strip() else "") + cmd_line + "\n"
    try:
        p = subprocess.run(["crontab", "-"], input=new_crontab, text=True, timeout=10)
    except Exception as e:
        log(f"[!] Could not write crontab: {e}")
        return False
    if p.returncode == 0:
        log(f"[+] Cron entry added: {cmd_line}")
        return True
    log("[!] Failed to install cron entry.")
    return False


# --------------------------------------------------------- HTML host overview
def build_html_map(report, path):
    """
    Builds a grid of host cards (IP, vendor, ports, finding count) color-coded
    by worst severity. This is a host OVERVIEW, not a network topology map -
    it does not show or infer connections/links between devices.
    """
    sev_color = {"CRITICAL": "#b00020", "HIGH": "#e05d00", "MEDIUM": "#d9a400",
                 "LOW": "#0a7ea4", "INFO": "#6b7280", "NONE": "#16a34a"}

    def worst(h):
        for s in SEV_ORDER:
            if any(f["severity"] == s for f in h["findings"]):
                return s
        return "NONE"

    nodes_html = []
    for h in report["hosts"]:
        sev = worst(h)
        color = sev_color[sev]
        port_list = ", ".join(str(p) for p in sorted(h["services"])) or "none"
        mac = h.get("mac")
        vendor = f"<div class='vendor'>{esc(mac_vendor(mac))} ({esc(mac)})</div>" if mac else ""
        nodes_html.append(f"""
        <div class="node" style="border-color:{color}">
          <div class="ip" style="color:{color}">{esc(h['ip'])}</div>
          {vendor}
          <div class="ports">ports: {esc(port_list)}</div>
          <div class="count">{len(h['findings'])} finding(s)</div>
        </div>""")

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>NetAudit Host Overview</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 24px;
          background: #0f1117; color: #e5e7eb; }}
  h1 {{ font-size: 22px; margin-bottom: 4px; }}
  .meta {{ color: #9ca3af; margin-bottom: 24px; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 14px; }}
  .node {{ background: #1a1d27; border: 2px solid; border-radius: 10px; padding: 14px; }}
  .ip {{ font-weight: 700; font-size: 16px; margin-bottom: 4px; }}
  .vendor {{ font-size: 11px; color: #9ca3af; margin-bottom: 6px; }}
  .ports {{ font-size: 12px; color: #d1d5db; margin-bottom: 4px; word-break: break-word; }}
  .count {{ font-size: 12px; color: #9ca3af; }}
</style></head>
<body>
  <h1>🛡 NetAudit Host Overview</h1>
  <div class="meta">Target: {esc(report['target'])} &nbsp;|&nbsp; Generated: {esc(report['started'])} &nbsp;|&nbsp;
  Hosts up: {len(report['hosts'])}/{report['scanned']}</div>
  <div class="grid">{''.join(nodes_html)}</div>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


def iter_report_findings(report):
    """Yield normalized finding rows for machine-readable report formats."""
    for host in report["hosts"]:
        for finding in host["findings"]:
            port = finding.get("port")
            service = host.get("services", {}).get(port, {}).get("service", "") if port else ""
            yield {
                "host": host["ip"],
                "port": port or "",
                "service": service,
                "severity": finding["severity"],
                "confidence": finding.get("confidence", "MEDIUM"),
                "title": finding["title"],
                "evidence": finding.get("evidence", ""),
                "fix": finding["fix"],
            }


def csv_safe(value):
    """Neutralise spreadsheet formula injection in a CSV cell.

    A cell that starts with =, +, -, @, tab or CR/LF is interpreted as a formula by
    Excel/Sheets when the CSV is opened, and banner-derived fields can contain such
    text from an untrusted remote host. Prefixing with an apostrophe forces it to be
    treated as literal text."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text
    return text


def _dump_json(report, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)


def build_csv_report(report, path):
    fields = ["host", "port", "service", "severity", "confidence", "title", "evidence", "fix"]
    with open(path, "w", encoding="utf-8-sig", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in row.items()}
                         for row in iter_report_findings(report))


def _sarif_rule_id(title):
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return f"netaudit/{slug[:80] or 'finding'}"


def build_sarif_report(report, path):
    level_by_severity = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    rules = {}
    results = []
    for finding in iter_report_findings(report):
        rule_id = _sarif_rule_id(finding["title"])
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": finding["title"],
            "shortDescription": {"text": finding["title"]},
            "help": {"text": finding["fix"]},
            "properties": {"severity": finding["severity"]},
        })
        location = f"network://{finding['host']}"
        if finding["port"]:
            location += f":{finding['port']}"
        message = finding["title"]
        if finding["evidence"]:
            message += f" Evidence: {finding['evidence']}"
        results.append({
            "ruleId": rule_id,
            "level": level_by_severity[finding["severity"]],
            "message": {"text": message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": location}
            }}],
            "properties": {
                "host": finding["host"],
                "port": finding["port"],
                "service": finding["service"],
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "fix": finding["fix"],
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "NetAudit",
                "informationUri": "https://github.com/AMG-ir/netaudit",
                "rules": list(rules.values()),
            }},
            "invocations": [{"executionSuccessful": True}],
            "results": results,
        }],
    }
    with open(path, "w", encoding="utf-8") as output:
        json.dump(sarif, output, indent=2, ensure_ascii=False)


def severity_rank(severity):
    """Rank of a severity label (0 = most severe, per SEV_ORDER).

    Unknown or missing labels rank as 0 (most severe) rather than raising, because this
    drives a *visibility* filter in a security tool: a finding must never be silently
    hidden just because its severity string is unexpected. A bare ``.index()`` here used
    to crash the whole report render on any label outside the five known ones.
    """
    try:
        return SEV_ORDER.index(severity)
    except ValueError:
        return 0


def compute_exit_worst(hosts):
    """Return 'CRITICAL' / 'HIGH' / None for the exit code, from the FULL findings.
    Must be called BEFORE filter_report_findings so --min-severity cannot change it."""
    for h in hosts:
        if any(f["severity"] == "CRITICAL" for f in h["findings"]):
            return "CRITICAL"
    for h in hosts:
        if any(f["severity"] == "HIGH" for f in h["findings"]):
            return "HIGH"
    return None


def filter_report_findings(report, minimum_severity):
    threshold = SEV_ORDER.index(minimum_severity) if minimum_severity in SEV_ORDER else len(SEV_ORDER)
    for host in report.get("hosts", []):
        host["findings"] = [
            finding for finding in host.get("findings", [])
            if severity_rank(finding.get("severity")) <= threshold
        ]


def load_advisories(path):
    """Read a --advisories JSON into a matchable advisory list.

    Accepts BOTH shapes: an operator list [{"product","below","cve"}] or a cve_database
    OSV cache {"advisories": [...]} (converted via as_matchable_advisories, so OSV data
    reaches the matcher). On any read/parse problem it logs and returns [] rather than
    aborting the scan - advisory matching is an optional enrichment."""
    if not path:
        return []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError) as error:
        log(f"[!] Could not read --advisories '{path}': {error}. Continuing without advisory matching.")
        return []
    if isinstance(loaded, dict) and "advisories" in loaded:
        import cve_database
        return cve_database.as_matchable_advisories(loaded)
    if isinstance(loaded, list):
        return loaded
    log(f"[!] --advisories '{path}' is neither a list nor an OSV cache; skipping matching.")
    return []


def print_report(report):
    log(paint("ACCENT", "\n" + "=" * 60))
    log(paint("ACCENT", f" NetAudit report - {report['started']}"))
    log(paint("ACCENT", "=" * 60))
    totals = {s: 0 for s in SEV_ORDER}
    for host in report["hosts"]:
        extra_bits = []
        if host.get("mac"):
            extra_bits.append(f"MAC {host['mac']} ({mac_vendor(host['mac'])})")
        if host.get("os_guess"):
            g = host["os_guess"]
            ttl_txt = g["ttl"] if g.get("ttl") is not None else "n/a"
            extra_bits.append(f"OS guess: {g['guess']} "
                              f"(method: {g.get('method', 'ttl')}, TTL {ttl_txt}, {g['confidence']})")
        extra = f"  [{' | '.join(extra_bits)}]" if extra_bits else ""
        log(f"\n{paint('SUCCESS', '[+]')} {paint('ACCENT', host['ip'])}{extra}  "
            f"open ports: {sorted(host['services']) or 'none'}")
        if host.get("discovery"):
            log(f"      {paint('DIM', 'Discovery:')} {', '.join(host['discovery'])}")
        if host.get("udp_ports"):
            log(f"      {paint('ACCENT', 'UDP open:')} {host['udp_ports']}")
        if host.get("udp_results"):
            for udp_port, result in sorted(host["udp_results"].items()):
                log(f"      {paint('DIM', f'UDP/{udp_port}:')} {result['state']} - {result['evidence']}")
        for port, svc in sorted(host["services"].items()):
            extra = f"  ({svc['banner']})" if svc["banner"] else ""
            confidence = svc.get("confidence", "")
            confidence_text = f" [{confidence}]" if confidence else ""
            product = f" ({svc['product']} {svc['version']})" if svc.get("product") else ""
            log(f"      {paint('INFO', f'{port}/tcp')}  {paint('ACCENT', svc['service'])}{product}"
                f"{confidence_text}{extra}")
        for f in sorted(host["findings"], key=lambda x: SEV_ORDER.index(x["severity"])):
            totals[f["severity"]] += 1
            where = f":{f['port']}" if f["port"] else ""
            log(f"   {paint(f['severity'], '[' + f['severity'] + ']'):<10} {host['ip']}{where} - {f['title']}")
            log(f"        fix: {f['fix']}")
            if f.get("evidence"):
                log(f"        evidence ({f.get('confidence', 'MEDIUM')}): {f['evidence']}")
        for sh in host.get("shares", []):
            log(f"   {paint('ACCENT', '[SHARE]')}    {sh['type'].upper()}  {sh['address']}  "
                f"(auth: {sh['auth']})")
            if sh["files"]:
                shown = ", ".join(sh["files"][:15])
                more = f"  (+{len(sh['files']) - 15} more)" if len(sh["files"]) > 15 else ""
                log(f"              files: {shown}{more}")
    log(paint("ACCENT", "\n" + "-" * 60))
    log(f" Hosts alive: {len(report['hosts'])}/{report['scanned']}   " +
          "  ".join(f"{s}: {n}" for s, n in totals.items() if n))
    log(paint("ACCENT", "-" * 60))


# ---------------------------------------------------- config file (strict allowlist)
# Only keys listed here can EVER come from a --config JSON file. This is a strict
# allowlist, not a denylist: a key like "yes" or "install_cron" that could bypass a
# safety prompt or trigger a privileged action is simply never recognized from a
# config file, no matter what the file contains - it can only be set on the real CLI.
def _valid_ports_str(v):
    return isinstance(v, str) and v.strip() != ""


CONFIG_SCHEMA = {
    "profile": (str, lambda v: v in ("quick", "standard", "deep")),
    "ports": (str, _valid_ports_str),
    "threads": (int, lambda v: 1 <= v <= MAX_SCAN_THREADS),
    "retries": (int, lambda v: 0 <= v <= MAX_PROBE_RETRIES),
    "timeout": ((int, float), lambda v: 0 < v <= 60),
    "color": (str, lambda v: v in ("auto", "always", "never")),
    "min_severity": (str, lambda v: v in SEV_ORDER),
    "max_hosts": (int, lambda v: v >= 0),
    "prefix": (int, lambda v: 0 <= v <= 32),
    "check_default_creds": (bool, lambda v: True),
    "check_shares": (bool, lambda v: True),
    "auto_install_tools": (bool, lambda v: True),
    "udp": (bool, lambda v: True),
    "udp_ports": (str, lambda v: v.strip() != ""),
    "check_upnp": (bool, lambda v: True),
    "fingerprint_os": (bool, lambda v: True),
    "mac_lookup": (bool, lambda v: True),
    "output": (str, lambda v: v.strip() != ""),
    "csv": (bool, lambda v: True),
    "csv_output": (str, lambda v: v.strip() != ""),
    "sarif": (bool, lambda v: True),
    "sarif_output": (str, lambda v: v.strip() != ""),
    "pdf": (bool, lambda v: True),
    "pdf_output": (str, lambda v: v.strip() != ""),
    "map": (bool, lambda v: True),
    "map_output": (str, lambda v: v.strip() != ""),
    "history": (bool, lambda v: True),
    "history_file": (str, lambda v: v.strip() != ""),
    "telegram_token": (str, lambda v: v.strip() != ""),
    "telegram_chat_id": (str, lambda v: v.strip() != ""),
    "skip_discovery": (bool, lambda v: True),
    "audit": (bool, lambda v: True),
    "discovery": (str, lambda v: v in ("tcp", "hybrid", "thorough")),
    "ignore": (str, lambda v: True),
    "all": (bool, lambda v: True),
    # Deliberately NOT here: "yes" (would bypass the permission prompt),
    # "targets" (scan scope must be explicit on the real CLI),
    # "install_cron" (installs a persistent scheduled job), "config" itself.
}


def load_validated_config(path):
    """Read a --config JSON file and return only the keys that pass CONFIG_SCHEMA.
    Anything not in the allowlist, or failing its type/range check, is dropped
    with a printed warning rather than silently accepted or silently ignored."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        sys.exit(f"[!] Could not read config file {path}: {e}")
    if not isinstance(cfg, dict):
        sys.exit(f"[!] Config file {path} must contain a JSON object, got {type(cfg).__name__}.")

    valid = {}
    for key, val in cfg.items():
        dest = key.replace("-", "_")
        if dest not in CONFIG_SCHEMA:
            log(f"[!] Config: '{key}' is not a recognized config option (or can't be set "
                  f"this way, e.g. -y/targets/install-cron) - ignored.")
            continue
        expected_type, validator = CONFIG_SCHEMA[dest]
        # bool is a subclass of int in Python, so explicitly reject True/False for
        # numeric fields instead of letting isinstance() silently accept them.
        type_ok = isinstance(val, expected_type) and not (
            isinstance(val, bool) and expected_type is not bool)
        if not type_ok:
            log(f"[!] Config: '{key}' should be {expected_type}, got {type(val).__name__} - ignored.")
            continue
        if not validator(val):
            log(f"[!] Config: '{key}' value {val!r} is out of the allowed range - ignored.")
            continue
        valid[dest] = val
    return valid


def _option_was_supplied(*names):
    # Detect a flag as supplied in all three real forms: "--ports 80", "--ports=80",
    # and the glued short form "-p80" / "-t200". The previous split("=") only caught
    # the first two, so "-p80" was treated as "not supplied" and the profile/config
    # silently overrode the user's explicit choice.
    for token in sys.argv[1:]:
        head = token.split("=", 1)[0]
        if head in names:
            return True
        for name in names:
            if (len(name) == 2 and name.startswith("-") and not name.startswith("--")
                    and token.startswith(name) and len(token) > len(name)):
                return True
    return False


def apply_scan_profile(args):
    profile_values = {
        "quick": {"ports": "common", "timeout": 0.5, "retries": 0, "threads": 200,
                  "discovery": "tcp"},
        "standard": {},
        "deep": {
            "ports": "all", "timeout": 1.0, "retries": 2, "threads": 300,
            "udp": True, "check_shares": True, "check_upnp": True,
            "fingerprint_os": True, "mac_lookup": True, "discovery": "thorough",
        },
    }
    option_names = {
        "ports": ("-p", "--ports"),
        "timeout": ("--timeout",),
        "retries": ("--retries",),
        "threads": ("-t", "--threads"),
        "discovery": ("--discovery",),
        "udp": ("--udp",),
        "check_shares": ("--check-shares",),
        "check_upnp": ("--check-upnp",),
        "fingerprint_os": ("--fingerprint-os",),
        "mac_lookup": ("--mac-lookup",),
    }
    for key, value in profile_values[args.profile].items():
        if not _option_was_supplied(*option_names.get(key, ())):
            setattr(args, key, value)


# ---------------------------------------------------------------- main
def main():
    # Pre-parse ONLY --config, before building the real parser's defaults, so that
    # config-file values become argparse defaults and real CLI flags always win -
    # argparse's own precedence rules handle this correctly, instead of the fragile
    # "does this still equal the default?" comparison used previously (which could
    # not tell an explicit CLI value from one that happened to match the default).
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config")
    pre_args, _ = pre.parse_known_args()
    config_defaults = load_validated_config(pre_args.config) if pre_args.config else {}

    class NetAuditHelpFormatter(argparse.RawDescriptionHelpFormatter):
        """Polished help layout: a clean fixed synopsis instead of the sprawling
        auto-generated usage line, colorized (bold cyan) section headings when
        the terminal supports it, and a wider help column. Purely cosmetic -
        it changes nothing about parsing."""
        def __init__(self, prog):
            super().__init__(prog, max_help_position=30, width=96)

        def _format_usage(self, usage, actions, groups, prefix):
            # argparse would wrap ~40 flags into a wall of text; show a tidy
            # synopsis and let the grouped sections below carry the detail.
            return ("usage: %(prog)s [OPTIONS] [TARGET ...]\n"
                    "       %(prog)s {-h, --help} | --version\n\n" % {"prog": self._prog})

        def start_section(self, heading):
            if USE_COLOR and heading:
                heading = f"\033[1;36m{heading}\033[0m"
            super().start_section(heading)

    DESCRIPTION = """\
NetAudit - scan a network, then analyze it and report weaknesses.

WHAT IT DOES
  Scans hosts, CIDR ranges and host names for open ports and then analyzes
  them: risky or backdoor-associated services, weak/expired TLS, outdated
  service banners, exposed shares, management-plane exposure and services that
  appeared since your last run. Prints a report and can write JSON, CSV,
  SARIF, PDF and HTML.

WHAT IT NEVER DOES
  Detection and enumeration only. It completes TCP handshakes and reads
  banners, but it does not exploit anything and is not a brute-forcer.
  --check-default-creds tries a handful of common defaults ONCE each, and
  --check-shares only lists shares reachable without a password: use those
  two on equipment you own.

QUICK START
  netaudit                     scan your auto-detected local LAN
  netaudit 192.168.1.0/24      scan one range
  netaudit 192.168.1.0/24 --all   thorough audit, PDF + HTML report
  netaudit -h                  the full option reference below

Only scan networks and devices you own or are explicitly authorized to test.
"""

    EXAMPLES = """\
EXAMPLES
  LAN scan (subnet auto-detected)
      netaudit

  Thorough audit - every compatible check, PDF + HTML report
      netaudit 192.168.1.0/24 --all

  Scripted / cron use - quiet, JSON only, branch on the exit code
      netaudit 192.168.1.0/24 -y -q -o report.json
      echo $?   # 0 clean, 2 CRITICAL, 3 HIGH

  Suppress findings you have already reviewed and accepted
      netaudit 192.168.1.0/24 --ignore 4444,192.168.1.10:8080

  Compare against the last scan of this exact range
      netaudit 192.168.1.0/24 --history

  Hourly scan with a Telegram alert on findings
      netaudit 192.168.1.0/24 --all \\
          --telegram-token <BOT_TOKEN> --telegram-chat-id <CHAT_ID> \\
          --install-cron '0 * * * *'

  Safe white-hat network audit with baseline indicators
      netaudit 192.168.1.0/24 --audit --history -y

  Read-only local endpoint audit (this machine)
      netaudit --endpoint-audit -o endpoint-report.json

  Advanced local audit with file integrity
      netaudit --advanced-audit --integrity-path ./app -o advanced-report.json

EXIT CODES
  0  ran fine, no HIGH or CRITICAL finding (MEDIUM/LOW/INFO also exit 0)
  1  usage or runtime error (bad --ports value, unreadable config, ...)
  2  at least one CRITICAL finding
  3  at least one HIGH finding and no CRITICAL

SEE ALSO
  netaudit-web(1)   the local web dashboard
  netaudit-agent(1) the read-only endpoint agent
  Full documentation: https://github.com/AMG-ir/netaudit
"""

    ap = argparse.ArgumentParser(
        prog="netaudit",
        description=DESCRIPTION,
        epilog=EXAMPLES,
        formatter_class=NetAuditHelpFormatter,
        add_help=False,
    )
    g_help = ap.add_argument_group("Help & version")
    g_help.add_argument("-h", "--help", action="help",
                        help="show this complete help and exit")
    g_help.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}",
                        help="show the version and exit")
    ap.add_argument("targets", nargs="*", default=None, metavar="TARGET",
                     help="One or more IPs, hostnames or CIDRs (e.g. 192.168.1.0/24 10.0.0.0/24). "
                          "Omit to auto-detect your real local subnet from the OS.")

    g_target = ap.add_argument_group("Target selection")
    g_target.add_argument("--prefix", type=int, default=None, metavar="N",
                     help="force this subnet prefix instead of the OS-reported one "
                          "(only used if exact detection fails or you want to override it)")
    g_target.add_argument("--max-hosts", type=int, default=4096, metavar="N",
                     help="refuse to expand targets into more than this many addresses combined "
                          "(safety limit against accidental huge scans, e.g. a /8). "
                          "Default: 4096. Use 0 to disable the limit entirely.")

    g_scan = ap.add_argument_group("Port & protocol scanning")
    g_scan.add_argument("-p", "--ports", default="common", metavar="SPEC",
                     help="'common' (~130 ports, default), 'all' (full 1-65535), "
                          "'1-1024' or '22,80,443'")
    g_scan.add_argument("-t", "--threads", type=int, default=200, metavar="N",
                     help=f"concurrent scan threads (1-{MAX_SCAN_THREADS}, default: 200)")
    g_scan.add_argument("--timeout", type=float, default=0.8, metavar="SEC",
                     help="per-port connect timeout in seconds (default: 0.8)")
    g_scan.add_argument("--retries", type=int, default=1, metavar="N",
                     help=f"retry timed-out probes (0-{MAX_PROBE_RETRIES}, default: 1)")
    g_scan.add_argument("--skip-discovery", action="store_true",
                     help="treat all targets as alive, skip the host-discovery phase")
    g_scan.add_argument("--discovery", choices=("tcp", "hybrid", "thorough"), default="hybrid",
                     help="host discovery: tcp only, hybrid TCP+ICMP (default), or thorough TCP+ICMP+ARP")
    g_scan.add_argument("--udp", action="store_true",
                     help="also scan common UDP services (DNS, NTP, SNMP, NetBIOS, SSDP, mDNS, etc). "
                          "Reports open/closed/filtered states with protocol evidence; slower and "
                          "less reliable than TCP by nature of the protocol.")
    g_scan.add_argument("--udp-ports", default=",".join(str(p) for p in UDP_NAMES), metavar="LIST",
                     help="comma-separated UDP ports to probe with --udp (default: common UDP services)")

    g_check = ap.add_argument_group("Detection checks")
    g_check.add_argument("--check-default-creds", action="store_true",
                     help="try a handful of common default credentials ONCE each against "
                          "HTTP Basic Auth / FTP. Not a brute forcer. Use only on your own gear.")
    g_check.add_argument("--check-shares", action="store_true",
                     help="discover SMB/NFS/FTP shares reachable without credentials and list "
                          "their top-level file names and addresses. Requires 'smbclient' and "
                          "'showmount' (nfs-common) to be installed for SMB/NFS.")
    g_check.add_argument("--check-upnp", action="store_true",
                     help="probe each host for UPnP/SSDP (port 1900/UDP) responses")
    g_check.add_argument("--fingerprint-os", action="store_true",
                     help="rough OS guess from ping TTL (Linux/Windows/network-gear). "
                          "Needs the system 'ping' command.")
    g_check.add_argument("--mac-lookup", action="store_true",
                     help="look up each host's MAC address and vendor from the local ARP/neighbor "
                          "table (only works for hosts on the same local link, not across routers)")
    g_check.add_argument("--ignore", default="", metavar="SPEC",
                     help="suppress findings you've already reviewed and accepted, so they "
                          "don't clutter every future run. Comma-separated entries, each "
                          "either a bare port ('4444' - ignore on ANY host) or "
                          "'ip:port' ('192.168.1.10:4444' - ignore only on that host). "
                          "One-shot CLI filter, not a persisted baseline - "
                          "pair it with --config to make it stick across runs.")
    g_check.add_argument("--audit", action="store_true",
                     help="run the safe white-hat audit layer: backdoor-associated port indicators, "
                          "management exposure, new-service anomalies and coverage evidence; "
                          "never exploits or brute-forces anything")
    g_check.add_argument("--endpoint-audit", action="store_true",
                     help="collect read-only local endpoint evidence (listeners, processes, "
                          "services and persistence); does not modify the computer")
    g_check.add_argument("--advanced-audit", action="store_true",
                     help="run the complete read-only local agent report with optional file hashes")
    g_check.add_argument("--integrity-path", action="append", default=[], metavar="PATH",
                     help="file or directory to hash for --advanced-audit; repeatable")
    g_check.add_argument("--advisories", metavar="JSON",
                      help="local JSON advisory list (or a cve_database OSV cache) to match "
                           "detected service versions against; works with a normal scan and "
                           "with --advanced-audit")
    g_check.add_argument("--baseline", metavar="JSON",
                      help="a previous --advanced-audit / agent JSON report to diff the "
                           "current file-integrity snapshot against (enables file_integrity.diff)")
    g_check.add_argument("--local-network", action="store_true",
                      help="collect read-only local DNS/ARP/DHCP evidence (resolvers, neighbor "
                           "table incl. IPv6, DHCP server from lease files) and include it in the report")
    g_check.add_argument("--check-signatures", action="append", default=[], metavar="PATH",
                      help="verify the digital signature of a file (Windows Authenticode / "
                           "Linux GPG detached .sig) and include the result; repeatable")

    g_report = ap.add_argument_group("Reporting & output")
    g_report.add_argument("-o", "--output", metavar="FILE", help="save JSON report to this file")
    g_report.add_argument("--csv", action="store_true", help="save a flat CSV findings report")
    g_report.add_argument("--csv-output", default="netaudit-report.csv", metavar="FILE",
                     help="path for the CSV report (default: netaudit-report.csv)")
    g_report.add_argument("--sarif", action="store_true",
                     help="save a SARIF 2.1.0 report for GitHub Code Scanning and CI")
    g_report.add_argument("--sarif-output", default="netaudit.sarif", metavar="FILE",
                     help="path for the SARIF report (default: netaudit.sarif)")
    g_report.add_argument("--min-severity", choices=SEV_ORDER, default="INFO",
                     help="include findings at or above this severity (default: INFO)")
    g_report.add_argument("--pdf", action="store_true",
                     help="also render a polished, human-friendly PDF report (needs 'reportlab'; "
                          "pairs well with --auto-install-tools to install it automatically)")
    g_report.add_argument("--pdf-output", default="netaudit-report.pdf", metavar="FILE",
                     help="path for the PDF report (default: netaudit-report.pdf)")
    g_report.add_argument("--map", action="store_true",
                     help="also render an HTML host overview (a color-coded grid of hosts, "
                          "NOT a network topology map - it doesn't show links between devices)")
    g_report.add_argument("--map-output", default="netaudit-hosts.html", metavar="FILE",
                     help="path for the HTML host overview (default: netaudit-hosts.html)")
    g_report.add_argument("--history", action="store_true",
                     help="compare this scan's open ports against the last run of the SAME "
                          "target scope (new/closed ports, new/returning/missing hosts)")
    g_report.add_argument("--history-file", default=HISTORY_FILE_DEFAULT, metavar="FILE",
                     help=f"where scan history is stored (default: {HISTORY_FILE_DEFAULT})")
    g_report.add_argument("-q", "--quiet", action="store_true",
                     help="suppress all progress/status/report console output - for scripted/cron "
                          "use where you only want the exit code and/or files from -o/--pdf/--map. "
                          "Does NOT suppress the permission prompt unless -y is also given")
    g_report.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                     help="colorize terminal output: auto (default), always, or never")

    g_auto = ap.add_argument_group("Automation & integration")
    g_auto.add_argument("--telegram-token", metavar="TOKEN",
                     help="Telegram bot token to send a scan summary to")
    g_auto.add_argument("--telegram-chat-id", metavar="ID",
                     help="Telegram chat ID to send the summary to")
    g_auto.add_argument("--install-cron", metavar="SCHEDULE",
                     help="install a crontab entry to re-run this exact scan on a schedule, e.g. "
                          "--install-cron '0 * * * *' for hourly. Requires 'crontab'.")
    g_auto.add_argument("--config", metavar="FILE",
                     help="JSON file of default CLI options (keys match flag names without "
                          "leading dashes, e.g. {\"ports\": \"all\", \"check_shares\": true}). "
                          "Real CLI flags always override it. Note: -y/--yes, targets and "
                          "--install-cron can NEVER be set this way, only on the real command line")
    g_auto.add_argument("--auto-install-tools", action="store_true",
                     help="if 'smbclient', 'showmount' or 'reportlab' are missing, install them "
                          "automatically (system package manager for binaries, pip for reportlab). "
                          "Needs root/sudo for system packages; you'll be prompted if required")

    g_conv = ap.add_argument_group("Convenience presets")
    g_conv.add_argument("--profile", choices=("quick", "standard", "deep"), default="standard",
                     help="scan preset: quick, standard (default), or deep")
    g_conv.add_argument("--all", action="store_true",
                     help="turn on every compatible check at once: full port range (unless "
                          "you also pass your own -p), --check-default-creds, --check-shares, "
                          "--udp, --check-upnp, --fingerprint-os, --mac-lookup, --pdf, --map, "
                          "--history. Thorough, not fast - noticeably slower than the defaults. "
                          "Does NOT imply --auto-install-tools, --install-cron, or Telegram "
                          "(those need sudo/pip side effects or secrets only you can provide) - "
                          "add them yourself alongside --all if you want them too")

    g_safety = ap.add_argument_group("Safety")
    g_safety.add_argument("-y", "--yes", action="store_true", help="skip the permission prompt")

    global QUIET, USE_COLOR
    # --help/--version are handled inside parse_args() and exit BEFORE the normal
    # USE_COLOR assignment, so decide color from argv + NO_COLOR up front. This makes
    # `netaudit --help --color never` (and NO_COLOR=1) print without ANSI codes, and keeps
    # help output deterministic regardless of whether stdout happens to be a tty.
    _argv = sys.argv[1:]
    for _i, _tok in enumerate(_argv):
        if _tok == "--color" and _i + 1 < len(_argv):
            _val = _argv[_i + 1]
            USE_COLOR = _val == "always" or (_val == "auto" and sys.stdout.isatty())
            break
        if _tok.startswith("--color="):
            _val = _tok.split("=", 1)[1]
            USE_COLOR = _val == "always" or (_val == "auto" and sys.stdout.isatty())
            break
    if os.environ.get("NO_COLOR"):
        USE_COLOR = False

    if config_defaults:
        ap.set_defaults(**config_defaults)  # CLI flags on sys.argv still override these
    args = ap.parse_args()
    apply_scan_profile(args)

    QUIET = args.quiet
    USE_COLOR = args.color == "always" or (args.color == "auto" and sys.stdout.isatty())

    if args.endpoint_audit or args.advanced_audit:
        result = endpoint_audit.audit_local_endpoint()
        if args.advanced_audit:
            files = advanced_audit.snapshot_files(args.integrity_path) if args.integrity_path else []
            advisories = load_advisories(args.advisories)
            # Build advisory-matchable service records from what was actually detected
            # (previously hardcoded to [], so --advisories never matched anything).
            services = advanced_audit.services_from_listeners(
                result.get("snapshot", {}).get("listeners", []))
            # Load the prior snapshot's file list so file_integrity.diff is computed
            # (previously never passed, so diff was always None).
            previous_files = None
            if args.baseline:
                try:
                    with open(args.baseline, "r", encoding="utf-8") as handle:
                        prior = json.load(handle)
                    previous_files = (prior.get("file_integrity", {}) or {}).get("current")
                except (OSError, ValueError, AttributeError) as error:
                    log(f"[!] Could not read --baseline '{args.baseline}': {error}. Skipping file-diff.")
                    previous_files = None
            result = advanced_audit.build_agent_report(
                result, files=files, previous_files=previous_files,
                services=services, advisories=advisories,
            )
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=2, ensure_ascii=False)
        elif not args.quiet:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if not 1 <= args.threads <= MAX_SCAN_THREADS:
        sys.exit(f"[!] --threads must be between 1 and {MAX_SCAN_THREADS}.")
    if args.timeout <= 0 or args.timeout > 60:
        sys.exit("[!] --timeout must be greater than 0 and no more than 60 seconds.")
    if not 0 <= args.retries <= MAX_PROBE_RETRIES:
        sys.exit(f"[!] --retries must be between 0 and {MAX_PROBE_RETRIES}.")

    if args.all:
        # Only widen --ports if the user left it at the default ("common") -
        # an explicit -p/--ports the user gave alongside --all is respected,
        # not silently overridden (same "explicit wins" principle as --config).
        if args.ports == "common":
            args.ports = "all"
        args.check_default_creds = True
        args.check_shares = True
        args.udp = True
        args.check_upnp = True
        args.fingerprint_os = True
        args.mac_lookup = True
        args.pdf = True
        args.map = True
        args.history = True
        log("[*] --all: enabling full port range (unless you set your own -p), "
            "default-creds check, share discovery, UDP scan, UPnP check, OS fingerprint, "
            "MAC lookup, PDF, HTML map, and history diff. This will take a while.")

    if not args.targets:
        ifaces = list_local_interfaces()
        if len(ifaces) > 1:
            # Multiple live interfaces (e.g. Wi-Fi + Ethernet + a VPN tun/wg) means
            # the UDP-connect heuristic in detect_local_ip() could easily pick the
            # wrong one (often the VPN, since routing tables tend to prefer it) -
            # ask rather than guess. In a non-interactive context (-y and/or -q,
            # where there's no one to ask and input() would just hang a script),
            # refuse instead of silently picking one.
            if args.yes or QUIET:
                iface_list = ", ".join(f"{name} ({ip})" for name, ip, _ in ifaces)
                sys.exit(
                    f"[!] Multiple network interfaces are up ({iface_list}) and no target "
                    f"was given, so auto-detection is ambiguous. Running non-interactively "
                    f"(-y/-q), so NetAudit won't guess which one you meant - pass the target "
                    f"explicitly, e.g.: python3 netaudit.py 192.168.1.0/24"
                )
            print("Multiple network interfaces are up - which one do you want to scan?")
            for i, (name, ip, cidr) in enumerate(ifaces, 1):
                print(f"  {i}) {name}: {ip}  ({cidr})")
            try:
                choice = input(f"Pick 1-{len(ifaces)}: ").strip()
            except (EOFError, KeyboardInterrupt):
                # Non-interactive/pipe/ctrl-D: exit cleanly instead of a raw traceback.
                sys.exit("\nAborted - interface selection needs an interactive terminal "
                         "(pass a target explicitly, e.g. netaudit 192.168.1.0/24).")
            if not choice.isdigit() or not (1 <= int(choice) <= len(ifaces)):
                sys.exit("Aborted - no valid interface chosen.")
            _, my_ip, net = ifaces[int(choice) - 1]
            if args.prefix:
                net = str(ipaddress.ip_network(f"{my_ip}/{args.prefix}", strict=False))
        elif len(ifaces) == 1:
            _, my_ip, net = ifaces[0]
            if args.prefix:
                net = str(ipaddress.ip_network(f"{my_ip}/{args.prefix}", strict=False))
        else:
            # Zero interfaces from list_local_interfaces() means either a single-NIC
            # host, or a platform where multi-interface listing isn't implemented
            # (macOS/Windows) - fall back to the original single-IP detection.
            net, my_ip = detect_local_network()
            if net and args.prefix:
                net = str(ipaddress.ip_network(f"{my_ip}/{args.prefix}", strict=False))
            if not net and my_ip and args.prefix:
                net = str(ipaddress.ip_network(f"{my_ip}/{args.prefix}", strict=False))
        if not net:
            sys.exit(
                "[!] Could not read your real subnet mask from the OS "
                f"(tried for platform '{sys.platform}').\n"
                "    Pass the target explicitly, e.g.:\n"
                "      python3 netaudit.py 192.168.1.0/24\n"
                "    Or check your mask yourself: 'ip addr' (Linux), 'ifconfig' (macOS), "
                "'ipconfig' (Windows)."
            )
        log(f"[*] No target given - detected your real subnet as {net} (your IP: {my_ip})")
        args.targets = [net]

    target_display = ", ".join(args.targets)

    if not args.yes:
        # Deliberately plain print(), not log(): this safety context must stay
        # visible even under --quiet - only -y skips it, never -q by itself.
        print("This tool must only be run against networks/devices you own or are")
        print("explicitly authorized to test. Scanning others without permission is illegal.")
        if not confirm(f"Scan {target_display} - is this YOUR OWN network (or do you have written "
                       f"permission)? [y/N] "):
            sys.exit("Aborted.")
    if args.check_default_creds and not args.yes:
        if not confirm("Confirm: only test default credentials on YOUR OWN devices? [y/N] "):
            sys.exit("Aborted.")
    if args.auto_install_tools and not args.yes:
        if not confirm("This may run 'sudo apt/dnf/...' and/or 'pip install' to add missing tools. "
                       "Proceed? [y/N] "):
            sys.exit("Aborted.")
    if args.install_cron and not args.yes:
        if not confirm(f"This will add a crontab entry running this scan on schedule "
                       f"'{args.install_cron}'. Proceed? [y/N] "):
            sys.exit("Aborted.")

    max_hosts = None if args.max_hosts == 0 else args.max_hosts
    # Two-phase: resolve + size-check every target BEFORE expanding any of them.
    # resolve_target()/target_host_count() are O(1) per target (ipaddress.num_addresses
    # doesn't enumerate) - this is what lets the combined-size check reject a huge
    # range (e.g. one /0 among several small CIDRs) without ever materializing a
    # giant list first. Only expand_target() - called after the check passes -
    # actually builds the per-address list, and only once we know the total is safe.
    resolved_targets = []
    try:
        for t in args.targets:
            resolved_targets.append((t, resolve_target(t)))
    except (IPv6NotSupportedError, ValueError) as e:
        sys.exit(f"[!] {e}")

    total_count = sum(target_host_count(r) for _, r in resolved_targets)
    if max_hosts is not None and total_count > max_hosts:
        sys.exit(
            f"[!] The combined targets expand to {total_count} addresses across "
            f"{len(args.targets)} target(s), which is over the safety limit of {max_hosts}. "
            f"Use smaller ranges, or pass --max-hosts {total_count} to raise the limit."
        )
    if args.audit:
        # Checked before scanning, so a bad scope fails immediately instead of after the
        # whole scan. The size limit was just enforced above with the scanner's own host
        # counter (which honours --max-hosts 0 = unlimited), so only the structural
        # checks run here.
        try:
            security_audit.validate_scope(args.targets, None)
        except ValueError as e:
            sys.exit(f"[!] {e}")

    all_targets = []
    for _, r in resolved_targets:
        all_targets.extend(expand_target(r))
    try:
        ports = parse_ports(args.ports)
    except PortSpecError as e:
        sys.exit(f"[!] --ports: {e}")
    try:
        ignore_global_ports, ignore_host_ports = parse_ignore_spec(args.ignore)
    except IgnoreSpecError as e:
        sys.exit(f"[!] --ignore: {e}")
    udp_ports = []
    if args.udp:
        for p in args.udp_ports.split(","):
            p = p.strip()
            if not p:
                continue
            if not p.isdigit() or not (1 <= int(p) <= 65535):
                sys.exit(f"[!] --udp-ports: '{p}' is not a valid port number (1-65535)")
            udp_ports.append(int(p))
        udp_ports = sorted(set(udp_ports))
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log(paint("ACCENT", f"[*] Phase 1: discovery on {len(all_targets)} address(es) across "
                         f"{len(args.targets)} target(s)..."))
    if args.skip_discovery:
        alive = all_targets
        discovery_evidence = {ip: ["forced:skip-discovery"] for ip in alive}
    else:
        with ThreadPoolExecutor(
            max_workers=_worker_count(args.threads, len(all_targets))
        ) as ex:
            discovery_results = list(ex.map(
                lambda ip: discover_host(ip, args.timeout, args.retries, args.discovery), all_targets
            ))
        alive = [ip for ip, result in zip(all_targets, discovery_results) if result[0]]
        discovery_evidence = {ip: result[1] for ip, result in zip(all_targets, discovery_results) if result[0]}
    log(paint("SUCCESS", f"    {len(alive)} host(s) up"))

    # Per-host scan+analyse was fully sequential: with 100+ live hosts the whole run
    # serialised even though scan_ports parallelises within a single host. Parallelise
    # across hosts. Each host is independent; ex.map preserves input order so the report
    # is identical to the sequential version. To avoid socket oversubscription (hosts x
    # per-host threads), scale the per-host thread count down when several hosts run at
    # once, keeping the total probe concurrency roughly at the requested --threads.
    def build_host_entry(ip, per_host_threads):
        log(paint("ACCENT", f"[*] Phase 2: scanning {ip} ({len(ports)} TCP ports" +
              (f" + {len(udp_ports)} UDP" if udp_ports else "") + ")..."))
        open_ports = scan_ports(ip, ports, args.timeout, per_host_threads, args.retries)
        udp_results = (scan_udp_results(ip, udp_ports, args.timeout, per_host_threads, args.retries)
                       if udp_ports else {})
        udp_details = {port: result["evidence"] for port, result in udp_results.items()
                       if result["state"] == "open"}
        udp_open = sorted(udp_details)
        log(paint("ACCENT", f"[*] Phase 3: analyzing {ip} ({len(open_ports)} TCP open)..."))
        services, findings, shares = analyze_host(
            ip, open_ports, args.timeout, args.check_default_creds,
            args.check_shares, args.auto_install_tools, args.check_upnp)
        for p in udp_open:
            if p in UDP_NAMES:
                # Confidence differs by probe type: ports with a protocol-specific
                # probe that got a parseable-looking reply are high confidence;
                # ports only probed with a generic filler byte got SOME reply but
                # we can't be sure it's really that service - say so explicitly.
                note = udp_details.get(p, "UDP response received")
                confidence = "HIGH" if p in UDP_PROBE_PORTS and UDP_PROBE_PORTS[p] != b"\x00" else "LOW"
                findings.append({"severity": "INFO", "port": p,
                                  "title": f"UDP {UDP_NAMES[p]} responds",
                                  "fix": "Confirm this service should be reachable; restrict if not",
                                  "confidence": confidence,
                                  "evidence": note})
        if ignore_global_ports or ignore_host_ports:
            findings = apply_ignore_filter(findings, ip, ignore_global_ports, ignore_host_ports)
        host_entry = {"ip": ip, "services": services, "findings": findings,
                      "shares": shares, "udp_ports": udp_open, "udp_results": udp_results,
                      "discovery": discovery_evidence.get(ip, [])}
        if args.mac_lookup:
            mac = get_mac_for_ip(ip)
            if mac:
                host_entry["mac"] = mac
                host_entry["vendor"] = mac_vendor(mac)
        if args.fingerprint_os:
            guess = os_fingerprint_ttl(ip, args.timeout, services)
            if guess:
                host_entry["os_guess"] = guess
        return host_entry

    hosts = []
    if alive:
        host_workers = min(len(alive), MAX_HOST_WORKERS)
        per_host_threads = max(10, args.threads // host_workers) if host_workers > 1 else args.threads
        if host_workers <= 1:
            hosts = [build_host_entry(ip, per_host_threads) for ip in alive]
        else:
            with ThreadPoolExecutor(max_workers=host_workers) as ex:
                hosts = list(ex.map(lambda ip: build_host_entry(ip, per_host_threads), alive))

    report = {"started": started, "target": target_display, "scanned": len(all_targets), "hosts": hosts}

    # Advisory/CVE matching against the scanner's versioned service detection. The
    # scanner already fingerprints product+version from banners, so --advisories (or an
    # OSV cache) is now matched against real detected versions - the connection that
    # previously existed only for the agent path. Services without a detected version are
    # skipped by the matcher, so this never fabricates a CVE for an unknown version.
    if args.advisories:
        advisories = load_advisories(args.advisories)
        versioned = advanced_audit.services_from_scan(report)
        report["cve_matches"] = advanced_audit.match_cve_advisories(versioned, advisories)
        if not args.quiet and report["cve_matches"]:
            log(f"\n[*] {len(report['cve_matches'])} advisory/CVE match(es) against detected "
                f"service versions from --advisories (indicators - verify before acting).")

    # Local network evidence (read-only resolvers / neighbor table incl. IPv6 / DHCP server).
    # Opt-in via --local-network so a normal scan doesn't shell out unprompted; a failure
    # here must never abort the scan.
    if args.local_network:
        import local_network_audit
        try:
            report["local_network"] = local_network_audit.collect_local_network()
        except Exception as error:  # noqa: BLE001 - evidence collection is best-effort
            report["local_network"] = {"error": str(error)}
            log(f"[!] --local-network collection failed: {error}")

    # File signature verification (Windows Authenticode / Linux GPG detached signature).
    if args.check_signatures:
        import signature_audit
        try:
            report["signature_check"] = signature_audit.verify_paths(args.check_signatures)
            if not args.quiet:
                summary = report["signature_check"].get("summary", {})
                log(f"[*] Signature check: {', '.join(f'{k}={v}' for k, v in summary.items()) or 'none'}")
        except Exception as error:  # noqa: BLE001
            report["signature_check"] = {"error": str(error)}
            log(f"[!] --check-signatures failed: {error}")

    changes = []
    if args.history:
        scope = history_scope_key(args.targets)
        history = load_history(args.history_file)
        changes = diff_against_history(report, history, scope)
        if changes:
            log("\n" + "=" * 60)
            log(" Changes since last scan of this same target scope")
            log("=" * 60)
            for c in changes:
                if c["host_down"]:
                    log(f"  [NOT SEEN] {c['ip']} - did not respond this scan "
                          f"(may be offline, or a transient blip)")
                elif c["back_online"]:
                    log(f"  [BACK ONLINE] {c['ip']} - responded again; ports: {c['new_ports'] or 'none'}")
                elif c["first_seen"]:
                    log(f"  [NEW HOST] {c['ip']} - ports: {c['new_ports']}")
                else:
                    if c["new_ports"]:
                        log(f"  {c['ip']}: NEW open ports {c['new_ports']}")
                    if c["closed_ports"]:
                        log(f"  {c['ip']}: closed ports {c['closed_ports']}")
        else:
            log("\n[*] No changes since the last recorded scan of this same target scope.")
        update_history(history, report, scope)
        save_history(args.history_file, history)
        log(f"[*] Scan history updated at {args.history_file}")

    if args.audit:
        security_audit.audit_report(report, changes,
                                    ignore_predicate(ignore_global_ports, ignore_host_ports))
        log(paint("ACCENT", "[*] Safe white-hat audit evidence attached (detection only)."))
    # Exit code must reflect the true worst HIGH-or-above finding, so compute it from the
    # FULL findings BEFORE filter_report_findings strips anything below --min-severity.
    # (Otherwise `--min-severity CRITICAL` would remove HIGH findings and wrongly exit 0.)
    exit_worst = compute_exit_worst(hosts)
    filter_report_findings(report, args.min_severity)
    print_report(report)

    # Each output writer is guarded: an unwritable/bad path must print a clear line and
    # continue, not raise a raw traceback after the scan already ran (and not silently
    # skip every later output, the Telegram notification, or the cron install).
    def _write_out(label, path, fn):
        try:
            fn()
        except OSError as exc:
            log(f"[!] Could not write {label} report to {path}: {exc}")
            return
        log(f"[*] {label} report saved to {path}")

    if args.output:
        _write_out("JSON", args.output,
                   lambda: _dump_json(report, args.output))
    if args.csv:
        _write_out("CSV", args.csv_output,
                   lambda: build_csv_report(report, args.csv_output))
    if args.sarif:
        _write_out("SARIF", args.sarif_output,
                   lambda: build_sarif_report(report, args.sarif_output))
    if args.pdf:
        if _ensure_reportlab(args.auto_install_tools):
            _write_out("PDF", args.pdf_output,
                       lambda: build_pdf_report(report, args.pdf_output))
    if args.map:
        _write_out("HTML host overview", args.map_output,
                   lambda: build_html_map(report, args.map_output))
    if args.telegram_token and args.telegram_chat_id:
        text = summarize_for_notification(report, changes)
        if send_telegram(args.telegram_token, args.telegram_chat_id, text):
            log("[*] Telegram notification sent.")
    if args.install_cron:
        # Rebuild the equivalent CLI args (minus --install-cron itself) for the cron job.
        cron_args = build_cron_args(args)
        if args.telegram_token and args.telegram_chat_id:
            # Don't put the bot token in crontab as plaintext ('crontab -l' is
            # readable by the owning user and sometimes by admins/backups).
            # Instead, write it to a 0600 file and have the cron job load it
            # via --config, same as any other config value.
            secrets_path = os.path.expanduser("~/.netaudit_telegram.json")
            try:
                # os.open's mode arg is only honored when CREATING the file - if it
                # already exists (e.g. from a previous run) with looser permissions,
                # that mode is silently ignored. chmod explicitly every time to be sure.
                fd = os.open(secrets_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.chmod(secrets_path, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump({"telegram_token": args.telegram_token,
                               "telegram_chat_id": args.telegram_chat_id}, f)
                cron_args += ["--config", secrets_path]
                log(f"[*] Telegram credentials stored at {secrets_path} (mode 600), "
                      f"referenced via --config instead of being written into crontab directly.")
            except OSError as e:
                log(f"[!] Could not write secrets file ({e}); NOT adding Telegram flags "
                      f"to the cron job to avoid putting the token in crontab as plaintext.")
        install_cron(args.install_cron, cron_args)

    # Exit code reflects the worst HIGH-or-above finding, so NetAudit can be used
    # in cron/CI/monitoring contexts that branch on the result:
    #   0 = ran fine, no HIGH or CRITICAL finding (MEDIUM/LOW/INFO still exit 0)
    #   2 = at least one CRITICAL finding
    #   3 = at least one HIGH finding (no CRITICAL)
    # (plain errors like a bad --ports value already exit 1 via sys.exit(str) above)
    # exit_worst was computed above from the pre-filter findings, so --min-severity
    # cannot change the exit code.
    if exit_worst == "CRITICAL":
        return 2
    if exit_worst == "HIGH":
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
