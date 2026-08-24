"""Detector base class and shared utilities."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from typing import Any

from sumud.models import Alert, Packet


def packet_evidence(packet: Packet) -> dict[str, Any]:
    """Summarize a packet as a small JSON-friendly evidence record."""
    return {
        "ts": packet.ts,
        "src_ip": packet.src_ip,
        "dst_ip": packet.dst_ip,
        "protocol": packet.protocol,
        "src_port": packet.src_port,
        "dst_port": packet.dst_port,
        "flags": sorted(packet.flags),
        "length": packet.length,
    }


class AdaptiveBaseline:
    """Learns a normal activity level and flags statistical outliers.

    Threshold detectors use a fixed cutoff, which is either too sensitive on a
    busy network (false positives) or too lax on a quiet one (missed attacks).
    This helper instead learns the distribution of observed per-source counts
    online, using Welford's algorithm for a running mean and variance, and
    reports a dynamic threshold of ``mean + sensitivity * stddev``.

    A configurable floor keeps the adaptive threshold from dropping so low that
    ordinary traffic trips it before enough has been seen to form a baseline,
    and guarantees a minimum bar on very quiet networks. The baseline only
    learns from counts at or below the current threshold, so a genuine attack
    does not teach the detector to accept the next one.
    """

    def __init__(self, floor: int, sensitivity: float = 4.0,
                 warmup: int = 30) -> None:
        self.floor = floor
        self.sensitivity = sensitivity
        self.warmup = warmup
        self._n = 0
        self._mean = 0.0
        self._m2 = 0.0

    def _stddev(self) -> float:
        if self._n < 2:
            return 0.0
        variance = self._m2 / (self._n - 1)
        return float(variance ** 0.5)

    def threshold(self) -> float:
        """Return the current dynamic threshold, never below the floor.

        Until enough samples have been seen (warmup), only the floor applies,
        so the detector behaves like a fixed-threshold one at first.
        """
        if self._n < self.warmup:
            return float(self.floor)
        dynamic = self._mean + self.sensitivity * self._stddev()
        return max(float(self.floor), dynamic)

    def observe(self, value: float) -> None:
        """Fold one observed count into the running mean and variance."""
        self._n += 1
        delta = value - self._mean
        self._mean += delta / self._n
        self._m2 += delta * (value - self._mean)

    def exceeds(self, value: float) -> bool:
        """Return whether *value* is over the current threshold, then learn.

        Values at or below the threshold update the baseline; values above it
        are treated as anomalies and are not learned from, so an attack cannot
        raise the bar for the next one.
        """
        over = value > self.threshold()
        if not over:
            self.observe(value)
        return over


class EvidenceBuffer:
    """Keeps the most recent packets per key, for attaching to an alert.

    Rate-based detectors fire on aggregate counts, but an analyst wants to see
    the actual packets involved. This bounded buffer retains a short tail of
    recent packets per source so a detector can hand a representative sample to
    the alert it raises, without holding unbounded history.
    """

    def __init__(self, sample_size: int = 8) -> None:
        self._sample_size = sample_size
        self._packets: dict[str, deque[Packet]] = defaultdict(
            lambda: deque(maxlen=sample_size)
        )

    def record(self, key: str, packet: Packet) -> None:
        self._packets[key].append(packet)

    def sample(self, key: str) -> list[dict[str, Any]]:
        """Return the retained packets for *key* as evidence records."""
        return [packet_evidence(p) for p in self._packets.get(key, ())]

    def reset(self, key: str) -> None:
        self._packets.pop(key, None)


class Detector(ABC):
    """Base class for all detection rules.

    A detector receives every packet via :meth:`inspect` and returns an
    :class:`Alert` when its condition fires, otherwise ``None``. Detectors keep
    whatever per-source state they need; they are never shared across engines.
    """

    #: Short, stable identifier used in alerts and configuration.
    rule: str = "detector"

    @abstractmethod
    def inspect(self, packet: Packet) -> Alert | None:
        """Inspect one packet and optionally return an alert."""
        raise NotImplementedError


class SlidingWindowCounter:
    """Counts events per key within a rolling time window.

    Used by rate-based detectors (scans, floods, brute force). Old events are
    evicted lazily on each record, so memory stays bounded by activity.
    """

    def __init__(self, window_seconds: float) -> None:
        self.window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def record(self, key: str, ts: float) -> int:
        """Record an event for *key* at time *ts*; return the current count."""
        bucket = self._events[key]
        bucket.append(ts)
        cutoff = ts - self.window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return len(bucket)

    def distinct_count(self, key: str) -> int:
        """Return the number of events currently in the window for *key*."""
        return len(self._events.get(key, ()))

    def reset(self, key: str) -> None:
        self._events.pop(key, None)


class DistinctSlidingWindow:
    """Tracks distinct integer values per key within a rolling window.

    Used by the port-scan detector to count how many *unique* destination
    ports a single source has touched recently.
    """

    def __init__(self, window_seconds: float) -> None:
        self.window = window_seconds
        self._events: dict[str, deque[tuple[float, int]]] = defaultdict(deque)

    def record(self, key: str, value: int, ts: float) -> int:
        bucket = self._events[key]
        bucket.append((ts, value))
        cutoff = ts - self.window
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        return len({v for _, v in bucket})

    def reset(self, key: str) -> None:
        self._events.pop(key, None)


class DistinctPairSlidingWindow:
    """Tracks distinct (str, int) pairs per key within a rolling window.

    Used by the distributed-scan detector to count unique (target_ip, port)
    combinations contacted by a source subnet, which catches coordinated scans
    where each individual bot stays under the per-IP threshold.
    """

    def __init__(self, window_seconds: float) -> None:
        self.window = window_seconds
        self._events: dict[str, deque[tuple[float, str, int]]] = defaultdict(deque)

    def record(self, key: str, host: str, port: int, ts: float) -> int:
        bucket = self._events[key]
        bucket.append((ts, host, port))
        cutoff = ts - self.window
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        return len({(h, p) for _, h, p in bucket})

    def reset(self, key: str) -> None:
        self._events.pop(key, None)
