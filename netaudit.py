#!/usr/bin/env python3
"""
NetAudit - scan a network, then analyze the results and report weaknesses.
Standard library only (Python 3.8+).

Phases:
  1) Host discovery   (TCP probes, no root needed)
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
import argparse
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
import time
import urllib.parse
import urllib.request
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


def log(*a, **kw):
    if not QUIET:
        print(*a, **kw)
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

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
}


def mac_vendor(mac):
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
          "LOW": "\033[36m", "INFO": "\033[37m"}
RESET = "\033[0m"
USE_COLOR = sys.stdout.isatty()

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
    # Expanded beyond the original ~25-port list (still far short of nmap's
    # top-1000, but covers a meaningfully wider slice of commonly-seen services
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
HTTP_PORTS = {80, 8000, 8008, 8080}
TLS_PORTS = {443, 993, 995, 8443}
PROBE_PORTS = [80, 443, 22, 445, 135, 3389, 8080, 53]

# Ports historically associated with well-known malware/RAT/backdoor families.
# A hit here is a strong red flag and is always reported as CRITICAL -
# the tool only reports that the port is open, it never connects as the trojan.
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
    (re.compile(r"OpenSSH_(\d)\.(\d+)"), lambda m: int(m.group(1)) == 7 and int(m.group(2)) <= 2,
     "OpenSSH 7.2 or older - check for known pre-auth and user-enum CVEs"),
    (re.compile(r"vsFTPd (\d)\.(\d)\.(\d)"), lambda m: m.group(0) == "vsFTPd 2.3.4",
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


# ---------------------------------------------------------------- scanning
def _probe_once(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((ip, port))
    except socket.timeout:
        return "timeout"
    except OSError:
        return None
    finally:
        s.close()
    if code == 0:
        return "open"
    if code in (errno.ECONNREFUSED, 111, 10061):
        return "closed"
    return None


def probe(ip, port, timeout, retries=1):
    """
    Return 'open', 'closed' (host replied with RST => host is up) or None.
    A single socket.timeout is ambiguous (could be a genuinely filtered port,
    or just a transient network blip/CPU hiccup under load) - retry once by
    default before giving up, so a flaky moment doesn't produce a false
    "closed/filtered" for a port that's actually open.
    """
    result = _probe_once(ip, port, timeout)
    attempts = 0
    while result == "timeout" and attempts < retries:
        result = _probe_once(ip, port, timeout)
        attempts += 1
    return None if result == "timeout" else result


def is_alive(ip, timeout):
    return any(probe(ip, p, timeout) for p in PROBE_PORTS)


def scan_ports(ip, ports, timeout, threads):
    with ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda p: probe(ip, p, timeout) == "open", ports))
    return [p for p, ok in zip(ports, results) if ok]


def grab_banner(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256).decode(errors="replace").strip().splitlines()
            return data[0][:120] if data else ""
    except OSError:
        return ""


# ------------------------------------------------------------ UDP scanning
def udp_probe(ip, port, timeout):
    """
    Return True if the UDP port looks open/responding.
    UDP has no handshake: a response (any payload) is a strong 'open' signal;
    silence is inconclusive (could be open+not-listening-for-this-probe, or
    filtered); an ICMP port-unreachable (seen as ConnectionRefusedError on a
    connected UDP socket) means closed.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.send(UDP_PROBE_PORTS.get(port, b"\x00"))
        s.recv(1024)
        return True
    except socket.timeout:
        return None  # open|filtered - inconclusive, we don't claim it's open
    except ConnectionRefusedError:
        return False
    except OSError:
        return None
    finally:
        s.close()


def scan_udp_ports(ip, ports, timeout, threads):
    with ThreadPoolExecutor(max_workers=min(threads, 50)) as ex:  # be gentler on UDP
        results = list(ex.map(lambda p: udp_probe(ip, p, timeout * 2), ports))
    return [p for p, ok in zip(ports, results) if ok]


# ------------------------------------------------------- OS fingerprinting
def os_fingerprint_ttl(ip, timeout):
    """
    Rough OS guess from the TTL of a single ping reply. Heuristic only:
    Linux/Unix commonly starts at TTL 64, Windows at 128, many routers at 255.
    Needs the system 'ping' binary; returns None if unavailable or no reply.
    """
    ping_cmd = ["ping", "-n" if sys.platform.startswith("win") else "-c", "1",
                "-w" if sys.platform.startswith("win") else "-W",
                str(int(timeout * 1000)) if sys.platform.startswith("win") else str(max(1, int(timeout) + 1)),
                ip]
    try:
        r = subprocess.run(ping_cmd, capture_output=True, text=True, timeout=timeout + 3)
    except Exception:
        return None
    m = re.search(r"[Tt][Tt][Ll]=(\d+)", r.stdout)
    if not m:
        return None
    ttl = int(m.group(1))
    if ttl <= 64:
        guess = "Linux/Unix/macOS (or close to the source)"
    elif ttl <= 128:
        guess = "Windows (or close to the source)"
    else:
        guess = "Network device / router (or close to the source)"
    # Explicitly low confidence: TTL is routinely altered by hops, NAT and some
    # firewalls, so this is a loose heuristic, never a confirmed identification.
    return {"ttl": ttl, "guess": guess, "confidence": "low (TTL heuristic only)"}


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
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(UDP_PROBE_PORTS[1900], (ip, 1900))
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
        return None
    finally:
        s.close()


# --------------------------------------------------------------- generic TLS
def port_speaks_tls(ip, port, timeout):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s):
            return True
    except Exception:
        return False


# ---------------------------------------------------------------- analysis
def check_http(ip, port, tls, timeout, add):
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
        headers = {k.lower(): v for k, v in r.getheaders()}
        body = r.read(2048).decode(errors="replace")
        status = r.status
        conn.close()
    except Exception:
        return ""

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
    if not tls and port == 80 and status not in (301, 302, 307, 308):
        add("LOW", port, "Site served over plain HTTP without redirect to HTTPS",
            "Redirect HTTP to HTTPS")
    if "<title>Index of /" in body or "Directory listing for" in body:
        add("MEDIUM", port, "Directory listing enabled", "Disable autoindex / directory browsing")
    return server


def check_tls(ip, port, timeout, add):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s) as ss:
            ver = ss.version()
    except Exception:
        return
    if ver in ("SSLv3", "TLSv1", "TLSv1.1"):
        add("HIGH", port, f"Deprecated protocol negotiated: {ver}", "Allow only TLS 1.2+")

    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False  # chain/expiry only; hostname is an IP here
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx2.wrap_socket(s) as ss:
            cert = ss.getpeercert()
            days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
            if days < 30:
                add("MEDIUM", port, f"TLS certificate expires in {int(days)} days",
                    "Renew the certificate")
    except ssl.SSLCertVerificationError as e:
        add("MEDIUM", port, f"TLS certificate not trusted: {e.verify_message}",
            "Install a valid certificate (e.g. Let's Encrypt) or fix the chain")
    except Exception:
        pass


def check_ftp_anon(ip, port, timeout, add, shares):
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=timeout)
        ftp.login()  # anonymous
        add("HIGH", port, "FTP allows anonymous login", "Disable anonymous access")
        try:
            names = ftp.nlst()
        except Exception:
            names = []
        ftp.quit()
        shares.append({
            "type": "ftp", "address": f"ftp://{ip}:{port}/",
            "auth": "anonymous (no password)", "files": names[:200],
        })
        if names:
            add("HIGH", port, f"Anonymous FTP exposes {len(names)} item(s) at ftp://{ip}:{port}/",
                "Disable anonymous access or restrict the exposed directory")
    except Exception:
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

    prefix = [] if _sp.run(["id", "-u"], capture_output=True, text=True).stdout.strip() == "0" else ["sudo"]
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
        conn.close()
        return r.status
    except Exception:
        return None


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
                "Change the default password immediately")
            return


def check_default_creds_ftp(ip, port, timeout, add):
    for user, pwd in DEFAULT_CREDS:
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=timeout)
            ftp.login(user, pwd)
            ftp.quit()
            add("CRITICAL", port, f"FTP accepted default credential '{user}:{pwd}'",
                "Change the default password immediately")
            return
        except ftplib.all_errors:
            continue
        except OSError:
            return


def analyze_host(ip, open_ports, timeout, check_creds=False, check_shares=False,
                  auto_install=False, do_check_upnp=False):
    findings, services, shares = [], {}, []

    def add(sev, port, title, fix):
        findings.append({"severity": sev, "port": port, "title": title, "fix": fix})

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

        if port in BACKDOOR_PORTS:
            # A port number alone never proves malware - many of these are also used
            # legitimately (4444 is a common dev/test port, 6667 is plain IRC, etc).
            # Flag it as something to verify, not a confirmed compromise.
            add("HIGH", port,
                f"Suspicious port exposure - historically associated with {BACKDOOR_PORTS[port]}. "
                f"This is NOT proof of infection, only a prompt to verify what's actually listening.",
                "Check which process owns this port (e.g. 'ss -lntp' / 'lsof -i') before assuming malware")

        if port in RISKY:
            add(RISKY[port][0], port, RISKY[port][1], RISKY[port][2])
        if port in IOT_PORTS:
            add(IOT_PORTS[port][0], port, IOT_PORTS[port][1], IOT_PORTS[port][2])

        # Opportunistic TLS detection on ports we don't already treat as TLS -
        # catches HTTPS/other TLS services running on nonstandard ports.
        if port not in TLS_PORTS and port not in (22, 21, 25) and port_speaks_tls(ip, port, timeout):
            check_tls(ip, port, timeout, add)
            if port in HTTP_PORTS or port not in COMMON_PORTS:
                check_http(ip, port, True, timeout, add)

        if banner.startswith("SSH-"):
            if banner.startswith("SSH-1."):
                add("CRITICAL", port, "SSH protocol version 1 supported", "Allow only SSH-2")
            m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
            if m and int(m.group(1)) < 8:
                add("MEDIUM", port, f"Old OpenSSH version ({banner}) - verify patch level",
                    "Update OpenSSH (distros may backport fixes, so verify)")
        if port == 21:
            check_ftp_anon(ip, port, timeout, add, shares)
            if check_creds:
                check_default_creds_ftp(ip, port, timeout, add)
        if port == 6379:
            check_redis(ip, port, timeout, add)
        if port in HTTP_PORTS:
            banner = check_http(ip, port, False, timeout, add)
            if check_creds:
                check_default_creds_http(ip, port, False, timeout, add)
        if port in TLS_PORTS:
            check_tls(ip, port, timeout, add)
            if port in (443, 8443):
                banner = check_http(ip, port, True, timeout, add)
                if check_creds:
                    check_default_creds_http(ip, port, True, timeout, add)

        if banner:
            check_version_flags(banner, add, port)

        services[port] = {"service": name, "banner": banner}

    if len(open_ports) > 15:
        add("MEDIUM", None, f"{len(open_ports)} open ports - host may lack firewall filtering",
            "Close unused services and enable a host firewall")
    return services, findings, shares


# ---------------------------------------------------------------- helpers
class IgnoreSpecError(ValueError):
    pass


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


class PortSpecError(ValueError):
    pass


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


def detect_local_ip():
    """Find this machine's LAN IP without needing real internet access."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet actually sent for UDP
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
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


def resolve_target(target):
    """
    Resolve a single target spec (IP, hostname, or CIDR) WITHOUT enumerating
    any individual addresses. Returns (kind, value):
      kind == "network": value is an ipaddress.IPv4Network
      kind == "host":    value is a single resolved IPv4 address string

    This split (resolve -> count -> expand, see target_host_count() and
    expand_target() below) exists so callers can check a size limit using
    cheap arithmetic (ipaddress.num_addresses is O(1)) BEFORE paying the cost
    of actually materializing every address into a list. Enumerating first
    and checking the limit after - which is what a single combined
    parse_targets(..., max_hosts=None) call per target used to do when
    building a combined total across multiple targets - means a huge range
    (e.g. one /0 slipped in among several small ones) still fully allocates
    before anything rejects it.

    IPv4 only, deliberately: the scanner itself uses AF_INET sockets
    throughout, so silently accepting an IPv6 address/CIDR/AAAA-only
    hostname here would produce confusing failures deep inside the scan
    instead of a clear error up front.
    """
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        try:
            # IPv4-only resolution by design (see docstring) - getaddrinfo with
            # AF_INET gives a clearer "no IPv4 address" error than gethostbyname's
            # generic gaierror would for an AAAA-only host.
            infos = socket.getaddrinfo(target, None, socket.AF_INET)
            return "host", infos[0][4][0]
        except socket.gaierror as e:
            raise IPv6NotSupportedError(
                f"Could not resolve '{target}' to an IPv4 address ({e}). "
                f"NetAudit is IPv4-only for now - if this host is IPv6-only, "
                f"it can't be scanned with this version."
            )
    if net.version == 6:
        raise IPv6NotSupportedError(
            f"'{target}' is an IPv6 address/network. NetAudit is IPv4-only for now - "
            f"IPv6 scanning isn't implemented (the scanner uses AF_INET sockets "
            f"throughout), so this target is rejected here rather than silently "
            f"mishandled later."
        )
    return "network", net


def target_host_count(resolved):
    """O(1) address count for a resolve_target() result - never enumerates."""
    kind, value = resolved
    if kind == "host":
        return 1
    net = value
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
            story.append(Paragraph(
                f"OS guess: {esc(h['os_guess']['guess'])} "
                f"(TTL {h['os_guess']['ttl']}, confidence: {esc(h['os_guess']['confidence'])})", body))
        if h.get("udp_ports"):
            story.append(Paragraph(
                f"UDP open: {', '.join(str(p) + ' (' + UDP_NAMES.get(p, '?') + ')' for p in h['udp_ports'])}",
                body))

        if h["services"]:
            svc_rows = [["Port", "Service", "Banner"]]
            for port, svc in sorted(h["services"].items()):
                svc_rows.append([str(port), esc(svc["service"]), esc((svc["banner"] or "-")[:60])])
            svc_table = Table(svc_rows, colWidths=[20 * mm, 35 * mm, 105 * mm])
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
                    f' {esc(f["title"])}{esc(where)}', body)
                fix_line = Paragraph(f"<b>Fix:</b> {esc(f['fix'])}", fix_style)
                row_table = Table([[sev_badge], [fix_line]], colWidths=[160 * mm])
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
            return json.load(f)
    except Exception:
        return {}


def save_history(path, history):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except OSError as e:
        log(f"[!] Could not save scan history to {path}: {e}")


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
            changes.append({"ip": h["ip"], "new_ports": sorted(cur_ports), "closed_ports": [],
                             "first_seen": True, "host_down": False, "back_online": False})
            continue
        prev_ports = set(prev.get("ports", []))
        new_ports = sorted(cur_ports - prev_ports)
        closed_ports = sorted(prev_ports - cur_ports)
        was_down = prev.get("down", False)
        if was_down:
            changes.append({"ip": h["ip"], "new_ports": new_ports, "closed_ports": [],
                             "first_seen": False, "host_down": False, "back_online": True})
        elif new_ports or closed_ports:
            changes.append({"ip": h["ip"], "new_ports": new_ports, "closed_ports": closed_ports,
                             "first_seen": False, "host_down": False, "back_online": False})

    for ip, prev in scope_hist.items():
        if ip not in seen_ips and not prev.get("down"):
            changes.append({"ip": ip, "new_ports": [], "closed_ports": [],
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
             f"Hoss up: {len(report['hosts'])}/{report['scanned']}"]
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
        current = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        existing = current.stdout if current.returncode == 0 else ""
    except Exception as e:
        log(f"[!] Could not read crontab: {e}")
        return False
    if cmd_line in existing:
        log("[*] This exact cron entry already exists.")
        return True
    new_crontab = existing.rstrip("\n") + ("\n" if existing.strip() else "") + cmd_line + "\n"
    try:
        p = subprocess.run(["crontab", "-"], input=new_crontab, text=True)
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


def print_report(report):
    log("\n" + "=" * 60)
    log(f" NetAudit report - {report['started']}")
    log("=" * 60)
    totals = {s: 0 for s in SEV_ORDER}
    for host in report["hosts"]:
        extra_bits = []
        if host.get("mac"):
            extra_bits.append(f"MAC {host['mac']} ({mac_vendor(host['mac'])})")
        if host.get("os_guess"):
            extra_bits.append(f"OS guess: {host['os_guess']['guess']} "
                               f"(TTL {host['os_guess']['ttl']}, {host['os_guess']['confidence']})")
        extra = f"  [{' | '.join(extra_bits)}]" if extra_bits else ""
        log(f"\n[+] {host['ip']}{extra}  open ports: {sorted(host['services']) or 'none'}")
        if host.get("udp_ports"):
            log(f"      UDP open: {host['udp_ports']}")
        for port, svc in sorted(host["services"].items()):
            extra = f"  ({svc['banner']})" if svc["banner"] else ""
            log(f"      {port}/tcp  {svc['service']}{extra}")
        for f in sorted(host["findings"], key=lambda x: SEV_ORDER.index(x["severity"])):
            totals[f["severity"]] += 1
            where = f":{f['port']}" if f["port"] else ""
            log(f"   {paint(f['severity'], '[' + f['severity'] + ']'):<10} {host['ip']}{where} - {f['title']}")
            log(f"        fix: {f['fix']}")
        for sh in host.get("shares", []):
            log(f"   [SHARE]    {sh['type'].upper()}  {sh['address']}  (auth: {sh['auth']})")
            if sh["files"]:
                shown = ", ".join(sh["files"][:15])
                more = f"  (+{len(sh['files']) - 15} more)" if len(sh["files"]) > 15 else ""
                log(f"              files: {shown}{more}")
    log("\n" + "-" * 60)
    log(f" Hosts alive: {len(report['hosts'])}/{report['scanned']}   " +
          "  ".join(f"{s}: {n}" for s, n in totals.items() if n))
    log("-" * 60)


# ---------------------------------------------------- config file (strict allowlist)
# Only keys listed here can EVER come from a --config JSON file. This is a strict
# allowlist, not a denylist: a key like "yes" or "install_cron" that could bypass a
# safety prompt or trigger a privileged action is simply never recognized from a
# config file, no matter what the file contains - it can only be set on the real CLI.
def _valid_ports_str(v):
    return isinstance(v, str) and v.strip() != ""


CONFIG_SCHEMA = {
    "ports": (str, _valid_ports_str),
    "threads": (int, lambda v: 1 <= v <= 2000),
    "timeout": ((int, float), lambda v: 0 < v <= 60),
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
    "pdf": (bool, lambda v: True),
    "pdf_output": (str, lambda v: v.strip() != ""),
    "map": (bool, lambda v: True),
    "map_output": (str, lambda v: v.strip() != ""),
    "history": (bool, lambda v: True),
    "history_file": (str, lambda v: v.strip() != ""),
    "telegram_token": (str, lambda v: v.strip() != ""),
    "telegram_chat_id": (str, lambda v: v.strip() != ""),
    "skip_discovery": (bool, lambda v: True),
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
        """Colorizes section headings (when the terminal supports it) and widens
        the help column a bit - purely cosmetic, changes nothing about parsing."""
        def __init__(self, prog):
            super().__init__(prog, max_help_position=32, width=100)

        def start_section(self, heading):
            if USE_COLOR and heading:
                heading = f"\033[1;36m{heading}\033[0m"
            super().start_section(heading)

    EXAMPLES = """\
examples:
  Quick scan of your own LAN (auto-detected):
      netaudit

  Thorough audit - every compatible check, PDF + HTML report:
      netaudit 192.168.1.0/24 --all

  Scripted/cron use - quiet, JSON only, branch on exit code:
      netaudit 192.168.1.0/24 -y -q -o report.json
      echo $?   # 0 = clean, 2 = CRITICAL found, 3 = HIGH found

  Suppress findings you've already reviewed and accepted:
      netaudit 192.168.1.0/24 --ignore 4444,192.168.1.10:8080

  Compare against the last scan of this exact range:
      netaudit 192.168.1.0/24 --history

  Hourly scan with a Telegram alert on findings:
      netaudit 192.168.1.0/24 --all \\
          --telegram-token <BOT_TOKEN> --telegram-chat-id <CHAT_ID> \\
          --install-cron '0 * * * *'

exit codes:
  0  ran fine, nothing above INFO severity found
  1  usage/runtime error (bad --ports value, unreadable config, etc.)
  2  at least one CRITICAL finding
  3  at least one HIGH finding (no CRITICAL)

Full documentation: https://github.com/AMG-ir/netaudit
"""

    ap = argparse.ArgumentParser(
        prog="netaudit",
        description="NetAudit - scan a network, then analyze it and report weaknesses.\n"
                     "Detection/enumeration only - this tool does not attempt to exploit anything.",
        epilog=EXAMPLES,
        formatter_class=NetAuditHelpFormatter,
    )
    ap.add_argument("targets", nargs="*", default=None, metavar="TARGET",
                     help="One or more IPs, hostnames or CIDRs (e.g. 192.168.1.0/24 10.0.0.0/24). "
                          "Omit to auto-detect your real local subnet from the OS.")

    g_target = ap.add_argument_group("target selection")
    g_target.add_argument("--prefix", type=int, default=None, metavar="N",
                     help="force this subnet prefix instead of the OS-reported one "
                          "(only used if exact detection fails or you want to override it)")
    g_target.add_argument("--max-hosts", type=int, default=4096, metavar="N",
                     help="refuse to expand targets into more than this many addresses combined "
                          "(safety limit against accidental huge scans, e.g. a /8). "
                          "Default: 4096. Use 0 to disable the limit entirely.")

    g_scan = ap.add_argument_group("port & protocol scanning")
    g_scan.add_argument("-p", "--ports", default="common", metavar="SPEC",
                     help="'common' (~130 ports, default), 'all' (full 1-65535), "
                          "'1-1024' or '22,80,443'")
    g_scan.add_argument("-t", "--threads", type=int, default=200, metavar="N",
                     help="concurrent scan threads (default: 200)")
    g_scan.add_argument("--timeout", type=float, default=0.8, metavar="SEC",
                     help="per-port connect timeout in seconds (default: 0.8)")
    g_scan.add_argument("--skip-discovery", action="store_true",
                     help="treat all targets as alive, skip the host-discovery phase")
    g_scan.add_argument("--udp", action="store_true",
                     help="also scan common UDP services (DNS, NTP, SNMP, NetBIOS, SSDP, mDNS, etc). "
                          "Slower and less reliable than TCP by nature of the protocol.")
    g_scan.add_argument("--udp-ports", default=",".join(str(p) for p in UDP_NAMES), metavar="LIST",
                     help="comma-separated UDP ports to probe with --udp (default: common UDP services)")

    g_check = ap.add_argument_group("detection checks")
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

    g_report = ap.add_argument_group("reporting & output")
    g_report.add_argument("-o", "--output", metavar="FILE", help="save JSON report to this file")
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

    g_auto = ap.add_argument_group("automation & integration")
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

    g_conv = ap.add_argument_group("convenience")
    g_conv.add_argument("--all", action="store_true",
                     help="turn on every compatible check at once: full port range (unless "
                          "you also pass your own -p), --check-default-creds, --check-shares, "
                          "--udp, --check-upnp, --fingerprint-os, --mac-lookup, --pdf, --map, "
                          "--history. Thorough, not fast - noticeably slower than the defaults. "
                          "Does NOT imply --auto-install-tools, --install-cron, or Telegram "
                          "(those need sudo/pip side effects or secrets only you can provide) - "
                          "add them yourself alongside --all if you want them too")

    g_safety = ap.add_argument_group("safety")
    g_safety.add_argument("-y", "--yes", action="store_true", help="skip the permission prompt")

    if config_defaults:
        ap.set_defaults(**config_defaults)  # CLI flags on sys.argv still override these
    args = ap.parse_args()

    global QUIET
    QUIET = args.quiet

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
            choice = input(f"Pick 1-{len(ifaces)}: ").strip()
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
        if input(f"Scan {target_display} - is this YOUR OWN network (or do you have written "
                 f"permission)? [y/N] ").lower() != "y":
            sys.exit("Aborted.")
    if args.check_default_creds and not args.yes:
        if input("Confirm: only test default credentials on YOUR OWN devices? [y/N] ").lower() != "y":
            sys.exit("Aborted.")
    if args.auto_install_tools and not args.yes:
        if input("This may run 'sudo apt/dnf/...' and/or 'pip install' to add missing tools. "
                  "Proceed? [y/N] ").lower() != "y":
            sys.exit("Aborted.")
    if args.install_cron and not args.yes:
        if input(f"This will add a crontab entry running this scan on schedule "
                 f"'{args.install_cron}'. Proceed? [y/N] ").lower() != "y":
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
    except IPv6NotSupportedError as e:
        sys.exit(f"[!] {e}")

    total_count = sum(target_host_count(r) for _, r in resolved_targets)
    if max_hosts is not None and total_count > max_hosts:
        sys.exit(
            f"[!] The combined targets expand to {total_count} addresses across "
            f"{len(args.targets)} target(s), which is over the safety limit of {max_hosts}. "
            f"Use smaller ranges, or pass --max-hosts {total_count} to raise the limit."
        )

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
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log(f"[*] Phase 1: discovery on {len(all_targets)} address(es) across {len(args.targets)} "
          f"target(s)...")
    if args.skip_discovery:
        alive = all_targets
    else:
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            flags = list(ex.map(lambda ip: is_alive(ip, args.timeout), all_targets))
        alive = [ip for ip, ok in zip(all_targets, flags) if ok]
    log(f"    {len(alive)} host(s) up")

    hosts = []
    for ip in alive:
        log(f"[*] Phase 2: scanning {ip} ({len(ports)} TCP ports" +
              (f" + {len(udp_ports)} UDP" if udp_ports else "") + ")...")
        open_ports = scan_ports(ip, ports, args.timeout, args.threads)
        udp_open = scan_udp_ports(ip, udp_ports, args.timeout, args.threads) if udp_ports else []
        log(f"[*] Phase 3: analyzing {ip} ({len(open_ports)} TCP open)...")
        services, findings, shares = analyze_host(
            ip, open_ports, args.timeout, args.check_default_creds,
            args.check_shares, args.auto_install_tools, args.check_upnp)
        for p in udp_open:
            if p in UDP_NAMES:
                # Confidence differs by probe type: ports with a protocol-specific
                # probe that got a parseable-looking reply are high confidence;
                # ports only probed with a generic filler byte got SOME reply but
                # we can't be sure it's really that service - say so explicitly.
                if p in UDP_PROBE_PORTS and UDP_PROBE_PORTS[p] != b"\x00":
                    note = "high confidence - protocol-specific probe answered"
                else:
                    note = "LOW confidence - only a generic probe got a reply; verify manually"
                findings.append({"severity": "INFO", "port": p,
                                  "title": f"UDP {UDP_NAMES[p]} responds ({note})",
                                  "fix": "Confirm this service should be reachable; restrict if not"})
        if ignore_global_ports or ignore_host_ports:
            findings = apply_ignore_filter(findings, ip, ignore_global_ports, ignore_host_ports)
        host_entry = {"ip": ip, "services": services, "findings": findings,
                      "shares": shares, "udp_ports": udp_open}
        if args.mac_lookup:
            mac = get_mac_for_ip(ip)
            if mac:
                host_entry["mac"] = mac
                host_entry["vendor"] = mac_vendor(mac)
        if args.fingerprint_os:
            guess = os_fingerprint_ttl(ip, args.timeout)
            if guess:
                host_entry["os_guess"] = guess
        hosts.append(host_entry)

    report = {"started": started, "target": target_display, "scanned": len(all_targets), "hosts": hosts}
    print_report(report)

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

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        log(f"[*] JSON report saved to {args.output}")
    if args.pdf:
        if _ensure_reportlab(args.auto_install_tools):
            build_pdf_report(report, args.pdf_output)
            log(f"[*] PDF report saved to {args.pdf_output}")
    if args.map:
        build_html_map(report, args.map_output)
        log(f"[*] HTML host overview saved to {args.map_output}")
    if args.telegram_token and args.telegram_chat_id:
        text = summarize_for_notification(report, changes)
        if send_telegram(args.telegram_token, args.telegram_chat_id, text):
            log("[*] Telegram notification sent.")
    if args.install_cron:
        # Rebuild the equivalent CLI args (minus --install-cron itself) for the cron job.
        cron_args = []
        if args.targets:
            cron_args.extend(args.targets)
        cron_args += ["-p", args.ports, "-t", str(args.threads), "--timeout", str(args.timeout),
                      "--max-hosts", str(args.max_hosts)]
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
        if args.history:
            cron_args += ["--history", "--history-file", args.history_file]
        if args.output:
            cron_args += ["-o", args.output]
        if args.pdf:
            cron_args += ["--pdf", "--pdf-output", args.pdf_output]
        if args.map:
            cron_args += ["--map", "--map-output", args.map_output]
        if args.auto_install_tools:
            cron_args.append("--auto-install-tools")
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

    # Exit code reflects the worst finding severity, so NetAudit can be used
    # in cron/CI/monitoring contexts that branch on the result instead of
    # always getting exit 0 regardless of what was found:
    #   0 = ran fine, nothing above INFO found
    #   2 = at least one CRITICAL finding
    #   3 = at least one HIGH finding (no CRITICAL)
    # (plain errors like a bad --ports value already exit 1 via sys.exit(str) above)
    worst = None
    for h in hosts:
        for f in h["findings"]:
            if f["severity"] == "CRITICAL":
                worst = "CRITICAL"
                break
        if worst == "CRITICAL":
            break
    if worst != "CRITICAL":
        for h in hosts:
            if any(f["severity"] == "HIGH" for f in h["findings"]):
                worst = "HIGH"
                break
    if worst == "CRITICAL":
        return 2
    if worst == "HIGH":
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
