"""SYN-flood detection.

A SYN flood sends a high rate of SYN packets (often to one port) without
completing the handshake, exhausting connection resources. We count SYN packets
per source over a short window and alert when the rate is abnormally high.
"""

from __future__ import annotations

from sumud.detection.base import Detector, EvidenceBuffer, SlidingWindowCounter
from sumud.models import Alert, Packet, Severity, TCPFlag


class SynFloodDetector(Detector):
    rule = "syn-flood"

    def __init__(self, window_seconds: float = 2.0,
                 syn_threshold: int = 100) -> None:
        self.threshold = syn_threshold
        self._syns = SlidingWindowCounter(window_seconds)
        self._evidence = EvidenceBuffer()
        self._alerted: set[str] = set()

    def inspect(self, packet: Packet) -> Alert | None:
        if packet.protocol != "tcp":
            return None
        if not (packet.has(TCPFlag.SYN) and not packet.has(TCPFlag.ACK)):
            return None

        self._evidence.record(packet.src_ip, packet)
        count = self._syns.record(packet.src_ip, packet.ts)
        if count >= self.threshold and packet.src_ip not in self._alerted:
            self._alerted.add(packet.src_ip)
            return Alert(
                ts=packet.ts,
                rule=self.rule,
                severity=Severity.HIGH,
                src_ip=packet.src_ip,
                summary=(f"Possible SYN flood from {packet.src_ip}: "
                         f"{count} SYNs in a short window"),
                detail={"syn_count": count, "target_port": packet.dst_port},
                dst_ip=packet.dst_ip,
                protocol="tcp",
                evidence=self._evidence.sample(packet.src_ip),
            )
        return None
