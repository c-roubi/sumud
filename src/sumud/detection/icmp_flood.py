"""ICMP flood detection.

A high rate of ICMP Echo Requests (ping) from a single source is the signature
of a ping flood, which saturates bandwidth or exhausts the target's interrupt
handling. We count ICMP packets per source over a short window and alert when
the rate is abnormally high.

This detector handles both ICMPv4 and ICMPv6 because the capture backend
normalizes both to ``protocol="icmp"``, and the flood heuristic is the same for
both. Only the packet rate matters, not the version.
"""

from __future__ import annotations

from sumud.detection.base import Detector, EvidenceBuffer, SlidingWindowCounter
from sumud.models import Alert, Packet, Severity


class IcmpFloodDetector(Detector):
    """Alerts when one source sends ICMP packets at a flood rate."""

    rule = "icmp-flood"

    def __init__(
        self,
        window_seconds: float = 3.0,
        packet_threshold: int = 100,
    ) -> None:
        self.threshold = packet_threshold
        self._counter = SlidingWindowCounter(window_seconds)
        self._evidence = EvidenceBuffer()
        self._window = window_seconds
        self._alerted: set[str] = set()

    def inspect(self, packet: Packet) -> Alert | None:
        if packet.protocol != "icmp":
            return None

        self._evidence.record(packet.src_ip, packet)
        count = self._counter.record(packet.src_ip, packet.ts)

        if count < self.threshold or packet.src_ip in self._alerted:
            return None

        self._alerted.add(packet.src_ip)
        return Alert(
            ts=packet.ts,
            rule=self.rule,
            severity=Severity.HIGH,
            src_ip=packet.src_ip,
            summary=(
                f"ICMP flood from {packet.src_ip}: "
                f"{count} packets in {self._window:.0f}s"
            ),
            detail={
                "icmp_count": count,
                "target": packet.dst_ip,
                "window_seconds": self._window,
            },
            dst_ip=packet.dst_ip,
            protocol="icmp",
            evidence=self._evidence.sample(packet.src_ip),
        )
