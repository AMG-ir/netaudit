"""Optional packet-to-event adapter. Capture is never enabled implicitly.

The packet->event conversion is split into a pure, scapy-free ``build_event`` so the
extraction logic (metadata selection, IPv6 scope handling, flag capture) is unit-testable
without a live interface. ``capture_events`` only adapts a scapy packet into that call.
"""

from __future__ import annotations

# Only ports that carry an ids_signatures / engine metadata rule get raw bytes attached,
# and only up to a small cap. Storing up to 4096 bytes of every packet (including the
# dashboard's own traffic) into a 10k-event RAM buffer was a privacy/retention problem;
# this keeps just enough to match a signature. This set MUST stay a superset of every
# port referenced by ids_signatures.SIGNATURES, or a captured signature can never fire:
# it includes 21 (FTP-ANON-ACCESS) and 23/2323 (TELNET-CLEARTEXT-AUTH) for that reason.
METADATA_PORTS = frozenset({21, 22, 2222, 23, 2323, 53, 80, 8000, 8080, 139, 445, 3389, 3390})
METADATA_MAX_BYTES = 512


def scapy_available():
    try:
        import scapy.all  # noqa: F401
        return True
    except ImportError:
        return False


def _clean_ip(value):
    """Normalize an address for downstream ipaddress-based validation.

    IPv6 link-local addresses arrive scapy-style with a zone/scope suffix
    (``fe80::1%eth0``). ``ipaddress.ip_address`` rejects the scope, and the IDS
    engine validates every event, so the zone is stripped here. Lowercasing is a
    no-op for IPv4 digits and canonicalizes IPv6 hex.
    """
    text = str(value)
    if "%" in text:  # strip IPv6 zone id (fe80::1%eth0 -> fe80::1)
        text = text.split("%", 1)[0]
    return text.strip().lower()


def _decode_metadata(raw):
    """Bounded, lossy-safe decode of a payload into signature metadata."""
    return bytes(raw)[:METADATA_MAX_BYTES].decode("utf-8", errors="replace")


def parse_dns_query_name(raw, over_tcp=False):
    """Extract the QNAME (dotted) from a DNS query payload, or None.

    The DNS-tunneling signal used to judge entropy/length on the raw payload decoded as
    UTF-8, but on the wire a domain name is length-prefixed labels (no dots), so that
    measured the wrong bytes. This returns the real query name so the engine can score
    per-label entropy. Handles DNS-over-TCP (a 2-byte length prefix before the message).
    Malformed/truncated/compressed input safely returns None (never raises)."""
    data = bytes(raw)
    offset = 12
    if over_tcp:
        # DNS over TCP prepends a 2-octet message length; skip it before the header.
        if len(data) < 14:
            return None
        offset = 14
    if len(data) < offset + 1:  # header + at least the root label
        return None
    labels = []
    i = offset
    n = len(data)
    while i < n:
        length = data[i]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:  # compression pointer - not expected in a query name
            break
        i += 1
        end = i + length
        if end > n:
            return None
        labels.append(data[i:end].decode("latin-1", errors="replace"))
        i = end
    return ".".join(labels) if labels else None


def build_event(src_ip, dst_ip, src_port, dst_port, protocol, timestamp,
                raw=b"", flags=None, length=None):
    """Build an IDS event dict from already-parsed packet fields.

    Pure (no scapy) so it can be unit-tested. ``raw`` is the transport payload;
    metadata is attached only for rule-bearing ports and capped. TCP ``flags``
    and wire ``length`` are carried through when known so the engine can later
    do rate/stealth detection without re-parsing.
    """
    src_port = int(src_port)
    dst_port = int(dst_port)
    event = {
        "timestamp": float(timestamp),
        "src_ip": _clean_ip(src_ip),
        "dst_ip": _clean_ip(dst_ip),
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
    }
    if flags is not None:
        event["flags"] = str(flags)
    if length is not None:
        event["length"] = int(length)
    # Attach metadata for a rule-bearing port in EITHER direction. A service
    # banner/response (e.g. SSH server on sport=22, HTTP 401 on sport=80) is the
    # packet that actually carries the signature, but its dport is an ephemeral
    # client port -- matching only dport silently dropped every server-side match.
    if raw and (src_port in METADATA_PORTS or dst_port in METADATA_PORTS):
        event["metadata"] = _decode_metadata(raw)
    # For DNS, also carry the parsed query name so the engine's tunneling signal works on
    # the real domain labels rather than on wire-format bytes misread as text. DNS-over-TCP
    # carries a 2-byte length prefix, so tell the parser which framing to expect.
    if raw and (src_port == 53 or dst_port == 53):
        name = parse_dns_query_name(raw, over_tcp=(protocol == "tcp"))
        if name:
            event["dns_qname"] = name
    return event


def capture_events(interface=None, count=0, callback=None, stop_event=None, bpf="ip"):
    if not scapy_available():
        raise RuntimeError("Packet capture requires Scapy and Npcap/libpcap")
    from scapy.all import IP, IPv6, TCP, UDP, sniff
    if count < 0 or count > 100000:
        raise ValueError("count must be between 0 and 100000")

    def _stop(packet):
        # With count=0, sniff would otherwise run forever; a stop_event lets
        # IDSAgent.stop() actually end the capture thread.
        return stop_event is not None and stop_event.is_set()

    def handle(packet):
        network = packet.getlayer(IP) or packet.getlayer(IPv6)
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        if not network or not transport:
            return
        is_tcp = packet.haslayer(TCP)
        try:
            raw = bytes(transport.payload)
        except Exception:  # noqa: BLE001 - malformed/unsupported layer, skip metadata
            raw = b""
        event = build_event(
            network.src, network.dst, transport.sport, transport.dport,
            "tcp" if is_tcp else "udp", packet.time,
            raw=raw, flags=str(transport.flags) if is_tcp else None,
            length=len(packet),
        )
        if callback:
            callback(event)
    # A default BPF of "ip" drops non-IP frames (ARP/STP noise). Operators can tighten it
    # - e.g. exclude the dashboard's own management port so the IDS does not ingest (and
    # potentially react to) its own traffic: bpf="ip and not port 8080".
    sniff(iface=interface, prn=handle, count=count, store=False, filter=bpf,
          stop_filter=_stop if stop_event else None)
