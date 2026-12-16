"""Optional packet-to-event adapter. Capture is never enabled implicitly."""

from __future__ import annotations


def scapy_available():
    try:
        import scapy.all  # noqa: F401
        return True
    except ImportError:
        return False


def capture_events(interface=None, count=0, callback=None):
    if not scapy_available():
        raise RuntimeError("Packet capture requires Scapy and Npcap/libpcap")
    from scapy.all import IP, IPv6, TCP, UDP, sniff
    if count < 0 or count > 100000:
        raise ValueError("count must be between 0 and 100000")
    def handle(packet):
        network = packet.getlayer(IP) or packet.getlayer(IPv6)
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        if not network or not transport:
            return
        event = {"timestamp": float(packet.time), "src_ip": network.src, "dst_ip": network.dst,
                 "dst_port": int(transport.dport), "protocol": "tcp" if packet.haslayer(TCP) else "udp"}
        if callback:
            callback(event)
    sniff(iface=interface, prn=handle, count=count, store=False)

