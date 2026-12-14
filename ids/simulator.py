"""Controlled lab traffic generator for Wireshark inspection and IDS validation."""

from __future__ import annotations

import time
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.utils import wrpcap


def generate_lab_packets(base_time: float | None = None) -> list[Packet]:
    """Build synthetic normal traffic plus port scan, SYN flood, and ICMP flood sequences."""
    t0 = base_time if base_time is not None else time.time()
    packets: list[Packet] = []

    def _stamp(pkt: Packet, offset: float) -> Packet:
        pkt.time = t0 + offset
        return pkt

    # Benign baseline traffic (DNS + HTTPS handshake)
    packets.append(
        _stamp(
            Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:99")
            / IP(src="192.168.10.15", dst="8.8.8.8")
            / UDP(sport=53512, dport=53),
            0.05,
        )
    )
    packets.append(
        _stamp(
            Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:99")
            / IP(src="192.168.10.15", dst="93.184.216.34")
            / TCP(sport=49152, dport=443, flags="SA"),
            0.10,
        )
    )

    # Simulated Port Scan from 10.0.0.55 across 14 ports
    for idx, dport in enumerate(range(20, 34)):
        packets.append(
            _stamp(
                Ether(src="aa:bb:cc:dd:ee:55", dst="00:11:22:33:44:99")
                / IP(src="10.0.0.55", dst="192.168.10.10")
                / TCP(sport=40000 + idx, dport=dport, flags="S"),
                1.0 + idx * 0.05,
            )
        )

    # Simulated SYN Flood from 10.0.0.66
    for idx in range(25):
        packets.append(
            _stamp(
                Ether(src="aa:bb:cc:dd:ee:66", dst="00:11:22:33:44:99")
                / IP(src="10.0.0.66", dst="192.168.10.10")
                / TCP(sport=50000 + idx, dport=80, flags="S"),
                3.0 + idx * 0.02,
            )
        )

    # Simulated ICMP Flood from 10.0.0.77
    for idx in range(24):
        packets.append(
            _stamp(
                Ether(src="aa:bb:cc:dd:ee:77", dst="00:11:22:33:44:99")
                / IP(src="10.0.0.77", dst="192.168.10.10")
                / ICMP(type=8, id=idx, seq=idx),
                5.0 + idx * 0.02,
            )
        )

    return packets


def generate_lab_pcap(output_path: str | Path, base_time: float | None = None) -> Path:
    """Write synthetic lab traffic to a Wireshark-compatible .pcap file."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    packets = generate_lab_packets(base_time=base_time)
    wrpcap(str(out), packets)
    return out
