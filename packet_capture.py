"""Optional packet-to-event adapter. Capture is never enabled implicitly."""

from __future__ import annotations


def scapy_available():
    try:
        import scapy.all  # noqa: F401
        return True
    except ImportError:
        return False


def capture_events(interface=None, count=0, callback=None, stop_event=None):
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
        event = {"timestamp": float(packet.time), "src_ip": network.src, "dst_ip": network.dst,
                 "dst_port": int(transport.dport), "protocol": "tcp" if packet.haslayer(TCP) else "udp"}
        # Attach bounded, decoded payload metadata so ids_signatures.inspect_metadata
        # and the engine's metadata rules have something to look at (without this the
        # DNS-tunnel / HTTP-pattern rules could never trigger).
        try:
            raw = bytes(transport.payload)
        except Exception:  # noqa: BLE001 - malformed/unsupported layer, skip metadata
            raw = b""
        if raw:
            event["metadata"] = raw[:4096].decode("utf-8", errors="replace")
        if callback:
            callback(event)
    sniff(iface=interface, prn=handle, count=count, store=False, stop_filter=_stop if stop_event else None)

