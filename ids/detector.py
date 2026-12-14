"""Sliding-window rule-based Intrusion Detection System (IDS) engine."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .parser import PacketEvent


@dataclass(frozen=True)
class Alert:
    timestamp_utc: str
    rule: str
    severity: str
    src_ip: str
    detail: str


class IntrusionDetector:
    """Detects port scans, SYN floods, and ICMP floods via sliding-window rate thresholds."""

    def __init__(
        self,
        window_seconds: float = 10.0,
        port_scan_threshold: int = 10,
        syn_flood_threshold: int = 20,
        icmp_flood_threshold: int = 20,
        alert_log_path: str | Path | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.syn_flood_threshold = syn_flood_threshold
        self.icmp_flood_threshold = icmp_flood_threshold
        self.alert_log_path = Path(alert_log_path) if alert_log_path else None

        self._port_hits: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._syn_hits: dict[str, deque[float]] = defaultdict(deque)
        self._icmp_hits: dict[str, deque[float]] = defaultdict(deque)
        self._last_alert_ts: dict[tuple[str, str], float] = {}
        self.alerts: list[Alert] = []

    def _emit_alert(self, ts: float, rule: str, severity: str, src_ip: str, detail: str) -> Alert | None:
        key = (rule, src_ip)
        last = self._last_alert_ts.get(key)
        if last is not None and (ts - last) < self.window_seconds:
            return None

        self._last_alert_ts[key] = ts
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        alert = Alert(timestamp_utc=iso, rule=rule, severity=severity, src_ip=src_ip, detail=detail)
        self.alerts.append(alert)

        if self.alert_log_path is not None:
            self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.alert_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(alert)) + "\n")
        return alert

    def inspect(self, event: PacketEvent) -> list[Alert]:
        """Process one PacketEvent and return any newly triggered alerts."""
        ts = event.timestamp
        cutoff = ts - self.window_seconds
        new_alerts: list[Alert] = []

        if event.protocol == "TCP" and event.dst_port is not None:
            ports_q = self._port_hits[event.src_ip]
            ports_q.append((ts, event.dst_port))
            while ports_q and ports_q[0][0] < cutoff:
                ports_q.popleft()
            distinct_ports = len({port for _, port in ports_q})
            if distinct_ports >= self.port_scan_threshold:
                alert = self._emit_alert(
                    ts,
                    "PORT_SCAN",
                    "HIGH",
                    event.src_ip,
                    f"{distinct_ports} distinct destination ports probed within {self.window_seconds}s",
                )
                if alert:
                    new_alerts.append(alert)

            # Pure SYN (S flag set without ACK) indicates half-open connection flood attempts
            if "S" in event.tcp_flags and "A" not in event.tcp_flags:
                syn_q = self._syn_hits[event.src_ip]
                syn_q.append(ts)
                while syn_q and syn_q[0] < cutoff:
                    syn_q.popleft()
                if len(syn_q) >= self.syn_flood_threshold:
                    alert = self._emit_alert(
                        ts,
                        "SYN_FLOOD",
                        "CRITICAL",
                        event.src_ip,
                        f"{len(syn_q)} SYN packets sent within {self.window_seconds}s",
                    )
                    if alert:
                        new_alerts.append(alert)

        elif event.protocol == "ICMP":
            icmp_q = self._icmp_hits[event.src_ip]
            icmp_q.append(ts)
            while icmp_q and icmp_q[0] < cutoff:
                icmp_q.popleft()
            if len(icmp_q) >= self.icmp_flood_threshold:
                alert = self._emit_alert(
                    ts,
                    "ICMP_FLOOD",
                    "HIGH",
                    event.src_ip,
                    f"{len(icmp_q)} ICMP packets sent within {self.window_seconds}s",
                )
                if alert:
                    new_alerts.append(alert)

        return new_alerts
