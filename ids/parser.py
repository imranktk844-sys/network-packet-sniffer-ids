"""Multi-layer packet parser for Ethernet, IP, TCP, UDP, and ICMP headers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet


@dataclass(frozen=True)
class PacketEvent:
    timestamp: float
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    tcp_flags: str
    icmp_type: int | None
    length: int


def parse_scapy_packet(packet: Packet, timestamp: float | None = None) -> PacketEvent | None:
    """Extract L2-L4 header fields from a Scapy packet. Returns None if not IPv4."""
    if not packet.haslayer(IP):
        return None

    ts = float(timestamp if timestamp is not None else getattr(packet, "time", 0.0) or 0.0)
    eth = packet.getlayer(Ether)
    ip = packet.getlayer(IP)

    src_mac = eth.src if eth else "00:00:00:00:00:00"
    dst_mac = eth.dst if eth else "00:00:00:00:00:00"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = ""
    icmp_type: int | None = None
    protocol = f"IP/{ip.proto}"

    if packet.haslayer(TCP):
        tcp = packet.getlayer(TCP)
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = str(tcp.flags)
    elif packet.haslayer(UDP):
        udp = packet.getlayer(UDP)
        protocol = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif packet.haslayer(ICMP):
        icmp = packet.getlayer(ICMP)
        protocol = "ICMP"
        icmp_type = int(icmp.type)

    return PacketEvent(
        timestamp=ts,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        length=len(packet),
    )


def format_packet_event(event: PacketEvent) -> str:
    """Format a parsed packet event into a concise timestamped traffic log line."""
    iso = datetime.fromtimestamp(event.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    src = f"{event.src_ip}:{event.src_port}" if event.src_port is not None else event.src_ip
    dst = f"{event.dst_ip}:{event.dst_port}" if event.dst_port is not None else event.dst_ip
    extra = f" flags={event.tcp_flags}" if event.tcp_flags else (
        f" type={event.icmp_type}" if event.icmp_type is not None else ""
    )
    return f"[{iso} UTC] {event.protocol:<4} {src} -> {dst} ({event.length} B){extra}"
