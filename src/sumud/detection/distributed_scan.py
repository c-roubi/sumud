"""Distributed port scan detection.

A coordinated scan can stay under per-IP thresholds by spreading work across
many machines in the same network (a botnet or a compromised /24 subnet). This
detector aggregates SYN packets by the source /24 subnet and alerts when the
collective number of distinct (target IP, port) combinations crossed in a window
exceeds a threshold, even if no single IP in the subnet would trigger the
per-IP port-scan rule.

IPv4 only for now: the /24 aggregation is meaningless for IPv6, where /24
subnets do not exist in the same organizational sense.
"""

from __future__ import annotations

from sumud.detection.base import (
    Detector,
    DistinctPairSlidingWindow,
    EvidenceBuffer,
)
from sumud.models import Alert, Packet, Severity, TCPFlag


def _subnet24(ip: str) -> str | None:
    """Return the /24 network string for an IPv4 address, or None for IPv6."""
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


class DistributedScanDetector(Detector):
    """Alerts when a /24 subnet collectively scans many (host, port) targets.

    Catches botnets and coordinated campaigns that individually stay below the
    per-source port-scan threshold.
    """

    rule = "distributed-scan"

    def __init__(
        self,
        window_seconds: float = 30.0,
        distinct_pairs: int = 80,
    ) -> None:
        self.threshold = distinct_pairs
        self._pairs = DistinctPairSlidingWindow(window_seconds)
        self._evidence = EvidenceBuffer(sample_size=12)
        self._window_seconds = window_seconds
        self._alerted: set[str] = set()

    def inspect(self, packet: Packet) -> Alert | None:
        if packet.protocol != "tcp":
            return None
        # Only consider connection attempts (SYN without ACK), same as port scan.
        if not (packet.has(TCPFlag.SYN) and not packet.has(TCPFlag.ACK)):
            return None

        subnet = _subnet24(packet.src_ip)
        if subnet is None:
            return None  # IPv6, skip

        self._evidence.record(subnet, packet)
        count = self._pairs.record(subnet, packet.dst_ip, packet.dst_port, packet.ts)

        if count < self.threshold or subnet in self._alerted:
            return None

        self._alerted.add(subnet)
        return Alert(
            ts=packet.ts,
            rule=self.rule,
            severity=Severity.HIGH,
            src_ip=subnet,
            summary=(
                f"Distributed scan from {subnet}: "
                f"{count} unique (host, port) targets in {self._window_seconds:.0f}s"
            ),
            detail={
                "subnet": subnet,
                "distinct_targets": count,
                "window_seconds": self._window_seconds,
            },
            dst_ip=packet.dst_ip,
            protocol="tcp",
            evidence=self._evidence.sample(subnet),
        )
