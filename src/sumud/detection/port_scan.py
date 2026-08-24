"""Port-scan detection.

A single source touching many distinct destination ports in a short window is
the classic signature of a port scan. We count distinct destination ports per
source IP over a rolling window and alert once the count crosses a threshold.
"""

from __future__ import annotations

from sumud.detection.base import (
    AdaptiveBaseline,
    Detector,
    DistinctSlidingWindow,
    EvidenceBuffer,
)
from sumud.models import Alert, Packet, Severity, TCPFlag


class PortScanDetector(Detector):
    rule = "port-scan"

    def __init__(self, window_seconds: float = 5.0,
                 distinct_ports: int = 15,
                 adaptive: bool = False) -> None:
        self.threshold = distinct_ports
        self._ports = DistinctSlidingWindow(window_seconds)
        self._evidence = EvidenceBuffer()
        self._alerted: set[str] = set()
        # In adaptive mode, the fixed threshold becomes a floor and the detector
        # learns the normal distinct-port count, alerting on statistical
        # outliers. This cuts false positives from benign partial scans.
        self._adaptive = AdaptiveBaseline(floor=distinct_ports) if adaptive else None

    def inspect(self, packet: Packet) -> Alert | None:
        if packet.protocol != "tcp":
            return None
        # A scan is characterised by connection attempts (SYN without ACK).
        if not (packet.has(TCPFlag.SYN) and not packet.has(TCPFlag.ACK)):
            return None

        self._evidence.record(packet.src_ip, packet)
        count = self._ports.record(packet.src_ip, packet.dst_port, packet.ts)

        if self._adaptive is not None:
            triggered = self._adaptive.exceeds(count)
        else:
            triggered = count >= self.threshold

        if triggered and packet.src_ip not in self._alerted:
            self._alerted.add(packet.src_ip)
            return Alert(
                ts=packet.ts,
                rule=self.rule,
                severity=Severity.HIGH,
                src_ip=packet.src_ip,
                summary=(f"Port scan from {packet.src_ip}: "
                         f"{count} ports in a short window"),
                detail={"distinct_ports": count, "last_port": packet.dst_port},
                dst_ip=packet.dst_ip,
                protocol="tcp",
                evidence=self._evidence.sample(packet.src_ip),
            )
        return None
