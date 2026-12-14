"""CLI for live packet capture, offline PCAP inspection, and controlled lab simulation."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from scapy.sendrecv import sniff
from scapy.utils import rdpcap

from .detector import IntrusionDetector
from .parser import format_packet_event, parse_scapy_packet
from .simulator import generate_lab_pcap


def analyze_packets(packets, detector: IntrusionDetector, verbose: bool = False) -> Counter[str]:
    """Feed Scapy packets through the parser and IDS detector."""
    proto_counts: Counter[str] = Counter()
    for pkt in packets:
        event = parse_scapy_packet(pkt)
        if event is None:
            continue
        proto_counts[event.protocol] += 1
        if verbose:
            print(format_packet_event(event))
        for alert in detector.inspect(event):
            print(f"[ALERT][{alert.severity}] {alert.timestamp_utc} {alert.rule} src={alert.src_ip} — {alert.detail}")
    return proto_counts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ids",
        description="Network Packet Sniffer and Rule-Based Intrusion Detection System.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sniff_p = sub.add_parser("sniff", help="Capture live packets on a network interface (Linux/root).")
    sniff_p.add_argument("--iface", "-i", default=None, help="Network interface (e.g. eth0, wlan0).")
    sniff_p.add_argument("--count", "-c", type=int, default=0, help="Number of packets to capture (0 = continuous).")
    sniff_p.add_argument("--log", default="logs/alerts.jsonl", help="Path to JSONL alert log.")
    sniff_p.add_argument("--verbose", "-v", action="store_true", help="Print every parsed packet.")

    analyze_p = sub.add_parser("analyze", help="Analyze an existing .pcap file captured by Scapy/Wireshark.")
    analyze_p.add_argument("--pcap", "-r", required=True, help="Input .pcap file path.")
    analyze_p.add_argument("--log", default="logs/alerts.jsonl", help="Path to JSONL alert log.")
    analyze_p.add_argument("--verbose", "-v", action="store_true", help="Print every parsed packet.")

    sim_p = sub.add_parser("simulate", help="Generate a synthetic lab .pcap and run IDS detection.")
    sim_p.add_argument("--output", "-o", default="captures/lab_attack.pcap", help="Output .pcap path.")
    sim_p.add_argument("--log", default="logs/alerts.jsonl", help="Path to JSONL alert log.")
    sim_p.add_argument("--verbose", "-v", action="store_true", help="Print every parsed packet.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    detector = IntrusionDetector(alert_log_path=args.log)

    if args.command == "sniff":
        def _handle(pkt):
            event = parse_scapy_packet(pkt)
            if event is None:
                return
            if args.verbose:
                print(format_packet_event(event))
            for alert in detector.inspect(event):
                print(f"[ALERT][{alert.severity}] {alert.timestamp_utc} {alert.rule} src={alert.src_ip} — {alert.detail}")

        sniff(iface=args.iface, count=args.count, prn=_handle, store=False)
        return 0

    if args.command == "analyze":
        packets = rdpcap(str(Path(args.pcap)))
        counts = analyze_packets(packets, detector, verbose=args.verbose)
        print(f"Summary: {dict(counts)} | Alerts triggered: {len(detector.alerts)}")
        return 0

    if args.command == "simulate":
        pcap_path = generate_lab_pcap(args.output)
        packets = rdpcap(str(pcap_path))
        counts = analyze_packets(packets, detector, verbose=args.verbose)
        print(f"Wrote {pcap_path} | Summary: {dict(counts)} | Alerts triggered: {len(detector.alerts)}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
