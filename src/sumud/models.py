"""Core data models.

Both the live capture backend and the simulation backend produce the same
normalized :class:`Packet` objects, so the detection engine never needs to know
which source it is reading from. Detections are emitted as :class:`Alert`
objects with a severity and a human-readable explanation.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Alert severity, ordered from least to most urgent."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# TCP flag letters we care about, kept as a small set for readability.
class TCPFlag(str, Enum):
    SYN = "S"
    ACK = "A"
    FIN = "F"
    RST = "R"
    PSH = "P"
    URG = "U"


@dataclass(slots=True)
class Packet:
    """A normalized network packet.

    Only the fields the detectors actually use are modeled. ``ts`` is a Unix
    timestamp; ``flags`` is the set of TCP flags present (empty for non-TCP).
    """

    ts: float
    src_ip: str
    dst_ip: str
    protocol: str = "tcp"          # tcp | udp | icmp
    src_port: int = 0
    dst_port: int = 0
    flags: frozenset[str] = field(default_factory=frozenset)
    length: int = 0

    def has(self, flag: TCPFlag) -> bool:
        return flag.value in self.flags

    @classmethod
    def now(cls, **kwargs: Any) -> Packet:
        """Convenience constructor that stamps the current time."""
        kwargs.setdefault("ts", time.time())
        return cls(**kwargs)


@dataclass(slots=True)
class Alert:
    """A detection result raised by a detector.

    Beyond the identifying fields, an alert can carry ``evidence``: a small
    sample of the packets that triggered it, so the UI and logs can show what
    was actually seen on the wire. ``dst_ip`` and ``protocol`` record the target
    and transport when the rule has a single clear one.
    """

    ts: float
    rule: str                      # short rule identifier, e.g. "port-scan"
    severity: Severity
    src_ip: str
    summary: str                   # human-readable, one line
    detail: dict[str, Any] = field(default_factory=dict)
    dst_ip: str = ""               # primary target, when the rule has one
    protocol: str = ""             # tcp | udp | icmp, when applicable
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
