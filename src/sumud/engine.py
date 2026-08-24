"""The detection engine.

The engine is deliberately source-agnostic: it consumes an iterator of
:class:`Packet` objects and feeds each one to every detector, emitting alerts
through a callback. This lets the same engine drive the CLI, the web dashboard,
and the test suite, over either live or simulated traffic.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from sumud.detection import DEFAULT_DETECTORS
from sumud.detection.base import Detector
from sumud.models import Alert, Packet

AlertCallback = Callable[[Alert], None]


@dataclass(slots=True)
class EngineStats:
    """Running totals for a monitoring session."""

    packets: int = 0
    alerts: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)

    def record_packet(self) -> None:
        self.packets += 1

    def record_alert(self, rule: str) -> None:
        self.alerts += 1
        self.by_rule[rule] = self.by_rule.get(rule, 0) + 1


class Engine:
    """Runs a set of detectors over a stream of packets."""

    def __init__(self, detectors: list[Detector] | None = None) -> None:
        if detectors is None:
            detectors = [cls() for cls in DEFAULT_DETECTORS]
        self.detectors = detectors
        self.stats = EngineStats()

    def feed(self, packet: Packet, on_alert: AlertCallback | None = None) -> list[Alert]:
        """Feed a single packet through all detectors, returning any alerts."""
        self.stats.record_packet()
        alerts: list[Alert] = []
        for detector in self.detectors:
            alert = detector.inspect(packet)
            if alert is not None:
                self.stats.record_alert(alert.rule)
                alerts.append(alert)
                if on_alert is not None:
                    on_alert(alert)
        return alerts

    def run(self, packets: Iterable[Packet],
            on_alert: AlertCallback | None = None) -> EngineStats:
        """Consume an iterable of packets to completion."""
        for packet in packets:
            self.feed(packet, on_alert)
        return self.stats
