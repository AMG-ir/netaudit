"""Read-only live network-traffic sampler.

Detection-only: it reads OS interface counters and socket tables, it never sends,
captures or modifies anything. The parsers are pure functions (text -> dict) so they
are unit-testable without a live OS; the sample() helpers dispatch by platform and
degrade to empty results on any failure.

The dashboard's /api/traffic endpoint turns successive cumulative snapshots into
per-second rates (bytes/s, packets/s) for the live chart.
"""

from __future__ import annotations

import os
import platform
import time


def _to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# --- Linux: /proc/net/dev --------------------------------------------------------

def parse_proc_net_dev(text):
    """Parse /proc/net/dev into {iface: {rx_bytes, rx_packets, tx_bytes, tx_packets}}.

    Header lines and the loopback-free data lines are handled; malformed lines are
    skipped rather than raising. Column order (Receive then Transmit):
      bytes packets errs drop fifo frame compressed multicast | bytes packets ...
    """
    result = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        name = name.strip()
        fields = rest.split()
        if not name or len(fields) < 16:
            continue
        try:
            result[name] = {
                "rx_bytes": int(fields[0]),
                "rx_packets": int(fields[1]),
                "tx_bytes": int(fields[8]),
                "tx_packets": int(fields[9]),
            }
        except (ValueError, IndexError):
            continue
    return result


# --- Linux: /proc/net/tcp{,6} and /proc/net/udp{,6} ------------------------------
# State codes: 01 ESTABLISHED, 0A LISTEN. First data column is "sl", second is
# "local_address", and the socket state is field index 3 of the row.

def parse_proc_net_sockets(text, wanted_states):
    """Count rows whose state column is in wanted_states (set of hex strings)."""
    wanted = {str(s).upper() for s in wanted_states}
    count = 0
    lines = (text or "").splitlines()
    for line in lines[1:]:  # skip header
        parts = line.split()
        if len(parts) >= 4 and parts[3].upper() in wanted:
            count += 1
    return count


def sample_connections_linux():
    """TCP/UDP socket counts from /proc/net (no subprocess). Returns None on failure."""
    try:
        est = lis = udp = 0
        for proto in ("tcp", "tcp6"):
            path = f"/proc/net/{proto}"
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    data = f.read()
                est += parse_proc_net_sockets(data, {"01"})
                lis += parse_proc_net_sockets(data, {"0A"})
        for proto in ("udp", "udp6"):
            path = f"/proc/net/{proto}"
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    udp += _count_udp(f.read())
        return {"established": est, "listen": lis, "udp": udp}
    except OSError:
        return None


def _count_udp(text):
    return max(0, len((text or "").splitlines()) - 1)


# --- macOS: netstat -ibn ---------------------------------------------------------

def parse_netstat_ib(text):
    """Best-effort parse of `netstat -ibn` into per-interface byte/packet counters.

    Each interface repeats once per address family; counters are identical across
    those rows, so we keep the MAX per interface name instead of summing (which would
    double count). Columns: Name Mtu Network Address Ipkts Ibytes Ierrs Inpackets
    Opkts Obytes Oerrs Outpackets. Returns {} if nothing parses.
    """
    result = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0] or parts[0] == "Name":
            continue
        name = parts[0].rstrip("*")
        # Ipkts/Ibytes at 4/5, Opkts/Obytes at 8/9 (full 12-column layout).
        ipkts, ibytes = _to_int(parts[4]), _to_int(parts[5])
        opkts, obytes = _to_int(parts[8]), _to_int(parts[9])
        if ibytes == 0 and obytes == 0 and ipkts == 0 and opkts == 0:
            continue
        prev = result.get(name)
        if prev is None or ibytes + obytes > prev["rx_bytes"] + prev["tx_bytes"]:
            result[name] = {"rx_bytes": ibytes, "rx_packets": ipkts,
                            "tx_bytes": obytes, "tx_packets": opkts}
    return result


# --- Windows: WMI Win32_PerfRawData_Tcpip_NetworkInterface (CSV) ------------------

# Accept several header spellings so both the WMI raw counters and any future
# Get-NetAdapterStatistics-style output parse without a code change. Column order
# is never assumed; fields are located by header name.
_RX_BYTES_KEYS = ("bytesreceivedpersec", "receivedbytes")
_TX_BYTES_KEYS = ("bytessentpersec", "sentbytes")
_RX_PACKETS_KEYS = ("packetsreceivedpersec", "receivedpacketcount")
_TX_PACKETS_KEYS = ("packetssentpersec", "sentpacketcount", "sentpackets")


def _find_col(header, candidates):
    for key in candidates:
        if key in header:
            return header.index(key)
    return None


def parse_adapter_stats_csv(text):
    """Parse a PowerShell CSV of per-interface *cumulative* counters into a dict.

    Primary source is `Win32_PerfRawData_Tcpip_NetworkInterface` (BytesReceivedPersec
    etc. are cumulative raw counters on the RawData class, which the caller diffs over
    time). Returns {} if nothing parses; never raises.
    """
    lines = [ln for ln in (text or "").replace("\r", "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return {}
    header = [h.strip().strip('"').lower() for h in lines[0].split(",")]
    name_i = header.index("name") if "name" in header else None
    rx_i = _find_col(header, _RX_BYTES_KEYS)
    tx_i = _find_col(header, _TX_BYTES_KEYS)
    if name_i is None or rx_i is None or tx_i is None:
        return {}
    rxp_i = _find_col(header, _RX_PACKETS_KEYS)
    txp_i = _find_col(header, _TX_PACKETS_KEYS)
    result = {}
    for line in lines[1:]:
        cells = [c.strip().strip('"') for c in line.split(",")]
        if len(cells) <= max(name_i, rx_i, tx_i):
            continue
        name = cells[name_i]
        if not name:
            continue
        result[name] = {
            "rx_bytes": _to_int(cells[rx_i]),
            "tx_bytes": _to_int(cells[tx_i]),
            "rx_packets": _to_int(cells[rxp_i]) if rxp_i is not None and rxp_i < len(cells) else 0,
            "tx_packets": _to_int(cells[txp_i]) if txp_i is not None and txp_i < len(cells) else 0,
        }
    return result


# --- Platform dispatch -----------------------------------------------------------

def _run(command):
    # Local import keeps this module importable even if endpoint_audit is reworked.
    import endpoint_audit
    return endpoint_audit.run_readonly_command(command, timeout=8)


def sample_interfaces():
    """Return {"interfaces": {name: {...}}, "source": str, "available": bool}.

    Never raises; on any unavailable path it returns an empty, unavailable snapshot.
    """
    system = platform.system().lower()
    try:
        if system == "linux":
            with open("/proc/net/dev", "r", encoding="utf-8", errors="replace") as f:
                ifaces = parse_proc_net_dev(f.read())
            return {"interfaces": ifaces, "source": "/proc/net/dev", "available": bool(ifaces)}
        if system == "darwin":
            ifaces = parse_netstat_ib(_run(["netstat", "-ibn"]))
            return {"interfaces": ifaces, "source": "netstat -ibn", "available": bool(ifaces)}
        if system == "windows":
            # WMI raw counters enumerate every adapter (incl. Wi-Fi) and are
            # localization-safe (property names, not display names). Get-NetAdapterStatistics
            # only surfaced a single adapter on some hosts, so we use the perf class instead.
            ps = ("Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface | "
                  "Select-Object Name,BytesReceivedPersec,BytesSentPersec,"
                  "PacketsReceivedPersec,PacketsSentPersec | ConvertTo-Csv -NoTypeInformation")
            ifaces = parse_adapter_stats_csv(_run(["powershell", "-NoProfile", "-Command", ps]))
            return {"interfaces": ifaces, "source": "Win32_PerfRawData_Tcpip_NetworkInterface", "available": bool(ifaces)}
    except OSError:
        pass
    return {"interfaces": {}, "source": None, "available": False}


def sample_connections():
    system = platform.system().lower()
    try:
        if system == "linux":
            return sample_connections_linux()
        if system == "darwin":
            return _parse_netstat_an(_run(["netstat", "-an"]))
        if system == "windows":
            # Windows netstat prints TCP/UDP lines indented under a "Proto" column, so
            # the parser matches on the leading token after stripping. Requesting every
            # protocol (no "-p TCP") is what makes UDP sockets appear at all; "-p TCP"
            # silently returned zero UDP connections.
            return _parse_netstat_an(_run(["netstat", "-an"]))
    except OSError:
        pass
    return None


def _parse_netstat_an(text):
    """Best-effort TCP/UDP counts from `netstat -an` (macOS/Windows).

    Windows indents every row under a "Proto" column, so the protocol token is read
    after stripping leading whitespace; macOS prints "udp4/tcp4" with no indent, which
    the same strip().startswith("udp") handles. Without the strip, Windows UDP lines
    (which begin with spaces) were never counted."""
    est = lis = udp = 0
    for line in (text or "").splitlines():
        low = line.strip().lower()
        if low.startswith("udp"):
            udp += 1
        elif "established" in low:
            est += 1
        elif "listen" in low:
            lis += 1
    return {"established": est, "listen": lis, "udp": udp}


# --- Aggregation -----------------------------------------------------------------

def totals(interfaces):
    rx_bytes = tx_bytes = rx_packets = tx_packets = 0
    for stats in (interfaces or {}).values():
        rx_bytes += stats.get("rx_bytes", 0)
        tx_bytes += stats.get("tx_bytes", 0)
        rx_packets += stats.get("rx_packets", 0)
        tx_packets += stats.get("tx_packets", 0)
    return {"rx_bytes": rx_bytes, "tx_bytes": tx_bytes,
            "rx_packets": rx_packets, "tx_packets": tx_packets}


def rates(prev_interfaces, curr_interfaces, elapsed):
    """Per-second byte/packet rates between two cumulative snapshots.

    Counters are monotonic since boot; a reset (negative delta) or a non-positive
    elapsed window yields zeros rather than a bogus spike. Returns a dict with the
    aggregate rx/tx bytes-per-second and packets-per-second plus per-interface rates.
    """
    if elapsed is None or elapsed <= 0:
        elapsed = 0.0
    per_iface = {}
    agg = {"rx_bps": 0, "tx_bps": 0, "rx_pps": 0, "tx_pps": 0}
    for name, curr in (curr_interfaces or {}).items():
        prev = (prev_interfaces or {}).get(name)
        if not prev:
            continue
        def d(key):
            delta = curr.get(key, 0) - prev.get(key, 0)
            return delta if delta > 0 else 0
        rx_bps = d("rx_bytes") / elapsed if elapsed else 0
        tx_bps = d("tx_bytes") / elapsed if elapsed else 0
        rx_pps = d("rx_packets") / elapsed if elapsed else 0
        tx_pps = d("tx_packets") / elapsed if elapsed else 0
        per_iface[name] = {"rx_bps": rx_bps, "tx_bps": tx_bps, "rx_pps": rx_pps, "tx_pps": tx_pps}
        agg["rx_bps"] += rx_bps
        agg["tx_bps"] += tx_bps
        agg["rx_pps"] += rx_pps
        agg["tx_pps"] += tx_pps
    agg["per_interface"] = per_iface
    return agg


def snapshot():
    """One cumulative reading: interfaces + connection counts + totals + timestamp."""
    reading = sample_interfaces()
    interfaces = reading["interfaces"]
    return {
        "interfaces": interfaces,
        "totals": totals(interfaces),
        "connections": sample_connections(),
        "source": reading["source"],
        "available": reading["available"],
        "captured_at": time.time(),
    }
