"""Tests for packet parsing, sliding-window IDS rules, PCAP replay, and alert logging."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from ids.cli import main
from ids.detector import IntrusionDetector
from ids.parser import format_packet_event, parse_scapy_packet


def test_parse_ethernet_ip_tcp_udp_icmp() -> None:
    tcp_pkt = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443, flags="S")
    udp_pkt = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=5000, dport=53)
    icmp_pkt = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8)

    e_tcp = parse_scapy_packet(tcp_pkt, timestamp=1700000000.0)
    e_udp = parse_scapy_packet(udp_pkt, timestamp=1700000001.0)
    e_icmp = parse_scapy_packet(icmp_pkt, timestamp=1700000002.0)

    assert e_tcp is not None and e_tcp.protocol == "TCP" and e_tcp.dst_port == 443 and "S" in e_tcp.tcp_flags
    assert e_udp is not None and e_udp.protocol == "UDP" and e_udp.dst_port == 53
    assert e_icmp is not None and e_icmp.protocol == "ICMP" and e_icmp.icmp_type == 8
    assert "TCP" in format_packet_event(e_tcp)


def test_detects_port_scan_syn_flood_and_icmp_flood(tmp_path: Path) -> None:
    log_file = tmp_path / "alerts.jsonl"
    detector = IntrusionDetector(
        window_seconds=10.0,
        port_scan_threshold=5,
        syn_flood_threshold=8,
        icmp_flood_threshold=8,
        alert_log_path=log_file,
    )

    # Normal traffic should not trigger alerts
    for i in range(3):
        evt = parse_scapy_packet(
            Ether(src="00:11:22:33:44:05", dst="00:11:22:33:44:01") / IP(src="192.168.1.5", dst="192.168.1.1") / TCP(sport=40000 + i, dport=443, flags="PA"),
            timestamp=100.0 + i,
        )
        assert evt is not None
        assert detector.inspect(evt) == []

    # Port scan across 5 distinct ports
    for i, port in enumerate([21, 22, 23, 80, 443]):
        evt = parse_scapy_packet(
            Ether(src="00:11:22:33:44:50", dst="00:11:22:33:44:10") / IP(src="10.0.0.50", dst="192.168.1.10") / TCP(sport=30000 + i, dport=port, flags="S"),
            timestamp=200.0 + i * 0.1,
        )
        assert evt is not None
        detector.inspect(evt)

    # SYN flood on port 80
    for i in range(8):
        evt = parse_scapy_packet(
            Ether(src="00:11:22:33:44:60", dst="00:11:22:33:44:10") / IP(src="10.0.0.60", dst="192.168.1.10") / TCP(sport=35000 + i, dport=80, flags="S"),
            timestamp=205.0 + i * 0.05,
        )
        assert evt is not None
        detector.inspect(evt)

    # ICMP flood
    for i in range(8):
        evt = parse_scapy_packet(
            Ether(src="00:11:22:33:44:70", dst="00:11:22:33:44:10") / IP(src="10.0.0.70", dst="192.168.1.10") / ICMP(type=8),
            timestamp=210.0 + i * 0.05,
        )
        assert evt is not None
        detector.inspect(evt)

    rules = {a.rule for a in detector.alerts}
    assert rules == {"PORT_SCAN", "SYN_FLOOD", "ICMP_FLOOD"}

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    parsed = [json.loads(line) for line in lines]
    assert {row["rule"] for row in parsed} == {"PORT_SCAN", "SYN_FLOOD", "ICMP_FLOOD"}


def test_cli_simulate_writes_pcap_and_alerts(tmp_path: Path) -> None:
    pcap_out = tmp_path / "lab.pcap"
    log_out = tmp_path / "alerts.jsonl"

    assert main(["simulate", "-o", str(pcap_out), "--log", str(log_out)]) == 0
    assert pcap_out.exists()
    assert log_out.exists()
    assert main(["analyze", "-r", str(pcap_out), "--log", str(tmp_path / "recheck.jsonl")]) == 0
