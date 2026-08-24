"""Brute-force detection.

Repeated connection attempts from one source to a service that commonly gates
access (SSH, RDP, FTP, databases) can indicate credential brute forcing. We
count new connections per (source, service-port) pair over a window.
"""

from __future__ import annotations

from sumud.detection.base import Detector, EvidenceBuffer, SlidingWindowCounter
from sumud.models import Alert, Packet, Severity, TCPFlag

#: Ports where repeated connections most plausibly indicate a login attack.
AUTH_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 389: "ldap", 445: "smb",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis",
}


class BruteForceDetector(Detector):
    rule = "brute-force"

    def __init__(self, window_seconds: float = 10.0,
                 attempt_threshold: int = 20) -> None:
        self.threshold = attempt_threshold
        self._attempts = SlidingWindowCounter(window_seconds)
        self._evidence = EvidenceBuffer()
        self._alerted: set[str] = set()

    def inspect(self, packet: Packet) -> Alert | None:
        if packet.protocol != "tcp":
            return None
        service = AUTH_PORTS.get(packet.dst_port)
        if service is None:
            return None
        if not (packet.has(TCPFlag.SYN) and not packet.has(TCPFlag.ACK)):
            return None

        key = f"{packet.src_ip}:{packet.dst_port}"
        self._evidence.record(key, packet)
        count = self._attempts.record(key, packet.ts)
        if count >= self.threshold and key not in self._alerted:
            self._alerted.add(key)
            return Alert(
                ts=packet.ts,
                rule=self.rule,
                severity=Severity.MEDIUM,
                src_ip=packet.src_ip,
                summary=(f"Possible {service} brute force from "
                         f"{packet.src_ip}: {count} attempts"),
                detail={"service": service, "port": packet.dst_port,
                        "attempts": count},
                dst_ip=packet.dst_ip,
                protocol="tcp",
                evidence=self._evidence.sample(key),
            )
        return None
