# Network Packet Sniffer & Intrusion Detection System

Live packet capture, multi-layer protocol parsing, and rule-based intrusion detection tool built with **Python**, **Scapy**, and **TCP/IP** socket/packet inspection for **Linux** environments, with `.pcap` output compatible with **Wireshark**.

## Features

- **Multi-Layer Header Parsing:** Captures and parses Ethernet, IP, TCP, UDP, and ICMP headers with formatted UTC traffic logging.
- **Rule-Based IDS Engine:** Sliding-window rate-threshold detection for:
  - **Port Scans** (distinct destination ports probed per source IP)
  - **SYN Floods** (high-rate SYN-only TCP packets)
  - **ICMP Floods** (high-rate ICMP packets)
- **Timestamped Alert Logging:** Writes structured JSONL alerts (`timestamp_utc`, `rule`, `severity`, `src_ip`, `detail`) with per-window deduplication.
- **Lab Attack Simulation & Wireshark Inspection:** Generates a synthetic `.pcap` trace containing benign traffic plus port scan, SYN flood, and ICMP flood traffic for offline replay and Wireshark verification.

## Quick Start

```bash
pip install -r requirements.txt

# Generate a controlled lab capture and run IDS detection
python -m ids.cli simulate -o captures/lab_attack.pcap --log logs/alerts.jsonl

# Analyze any Wireshark/tcpdump .pcap file
python -m ids.cli analyze -r captures/lab_attack.pcap --verbose

# Live capture on Linux (requires root / CAP_NET_RAW)
sudo python -m ids.cli sniff -i eth0 --verbose
```

## Running Tests

```bash
pytest -v
```
