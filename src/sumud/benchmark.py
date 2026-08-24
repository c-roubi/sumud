"""Detection accuracy benchmark.

Measures how well the detectors perform against known ground truth. The
simulator emits labeled traffic (each packet tagged with the attack it belongs
to, or ``None`` for benign), so we can run the engine over it and compare the
alerts it raises against what actually happened.

Accuracy is measured at the level of *incidents*, not individual packets,
because the detectors deliberately raise one alert per attack rather than one
per packet. For each run we count, per rule:

* true positives  - an injected attack of this type that was detected
* false negatives - an injected attack of this type that was missed
* false positives - an alert of this type with no corresponding injected attack

From these we derive precision, recall, and the F1 score, plus an overall
false-positive rate across benign sources. Runs are repeated over several seeds
and averaged, so the numbers are stable rather than the artifact of one lucky
stream.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from sumud.detection import (
    BruteForceDetector,
    DistributedScanDetector,
    IcmpFloodDetector,
    PortScanDetector,
    SynFloodDetector,
)
from sumud.detection.base import Detector
from sumud.engine import Engine
from sumud.simulate import Simulator


@dataclass(slots=True)
class RuleScore:
    """Accuracy counts and derived metrics for one rule."""

    rule: str
    true_positives: int = 0
    false_negatives: int = 0
    false_positives: int = 0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def to_dict(self) -> dict[str, float | int | str]:
        return {
            "rule": self.rule,
            "true_positives": self.true_positives,
            "false_negatives": self.false_negatives,
            "false_positives": self.false_positives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


@dataclass(slots=True)
class BenchmarkResult:
    """Aggregate benchmark outcome across all rules and runs."""

    runs: int
    per_rule: dict[str, RuleScore] = field(default_factory=dict)
    benign_sources: int = 0
    benign_false_positives: int = 0

    @property
    def macro_precision(self) -> float:
        scores = self.per_rule.values()
        return sum(s.precision for s in scores) / len(scores) if scores else 0.0

    @property
    def macro_recall(self) -> float:
        scores = self.per_rule.values()
        return sum(s.recall for s in scores) / len(scores) if scores else 0.0

    @property
    def macro_f1(self) -> float:
        scores = self.per_rule.values()
        return sum(s.f1 for s in scores) / len(scores) if scores else 0.0

    @property
    def false_positive_rate(self) -> float:
        """Fraction of benign sources that wrongly triggered any alert."""
        if not self.benign_sources:
            return 0.0
        return self.benign_false_positives / self.benign_sources

    def to_dict(self) -> dict[str, object]:
        return {
            "runs": self.runs,
            "macro_precision": round(self.macro_precision, 4),
            "macro_recall": round(self.macro_recall, 4),
            "macro_f1": round(self.macro_f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "per_rule": {r: s.to_dict() for r, s in self.per_rule.items()},
        }


# The attack scenarios the simulator injects, and therefore the rules we score.
_SCENARIOS = (
    "port-scan",
    "brute-force",
    "syn-flood",
    "icmp-flood",
    "distributed-scan",
)

DetectorFactory = Callable[[], list[Detector]]


def default_detectors() -> list[Detector]:
    """Fixed-threshold detector set (the standard configuration)."""
    return [
        PortScanDetector(),
        SynFloodDetector(),
        BruteForceDetector(),
        IcmpFloodDetector(),
        DistributedScanDetector(),
    ]


def adaptive_detectors() -> list[Detector]:
    """Detector set with the port-scan detector in adaptive-threshold mode."""
    return [
        PortScanDetector(adaptive=True),
        SynFloodDetector(),
        BruteForceDetector(),
        IcmpFloodDetector(),
        DistributedScanDetector(),
    ]


def _run_once(
    seed: int,
    packets: int,
    noise: bool,
    factory: DetectorFactory,
    result: BenchmarkResult,
) -> None:
    """Run one labeled stream through the engine and fold counts into result."""
    labeled = list(
        Simulator(seed=seed).labeled_stream(packets=packets, noise=noise)
    )

    # Ground truth: which attack types are present, and the set of benign
    # source addresses (so we can tell whether an alert was spurious).
    present: set[str] = {label for _, label in labeled if label is not None}
    attack_sources: set[str] = {
        pkt.src_ip for pkt, label in labeled if label is not None
    }
    benign_sources: set[str] = {
        pkt.src_ip for pkt, label in labeled if label is None
    }
    # A benign source that also appears as an attacker is not counted as benign.
    benign_only = benign_sources - attack_sources
    result.benign_sources += len(benign_only)

    engine = Engine(detectors=factory())
    fired_rules: set[str] = set()
    for pkt, _label in labeled:
        alert = None

        def collect(a: object) -> None:
            nonlocal alert
            alert = a

        engine.feed(pkt, collect)
        if alert is not None:
            rule = alert.rule  # type: ignore[attr-defined]
            src = alert.src_ip  # type: ignore[attr-defined]
            fired_rules.add(rule)
            # A false positive is an alert whose source did no attacking.
            if src in benign_only:
                result.benign_false_positives += 1
                score = result.per_rule.setdefault(rule, RuleScore(rule))
                score.false_positives += 1

    # Score detection of each scenario we know was injected.
    for rule in _SCENARIOS:
        score = result.per_rule.setdefault(rule, RuleScore(rule))
        if rule in present:
            if rule in fired_rules:
                score.true_positives += 1
            else:
                score.false_negatives += 1


def run_benchmark(
    runs: int = 10,
    packets: int = 700,
    noise: bool = True,
    factory: DetectorFactory | None = None,
) -> BenchmarkResult:
    """Run the benchmark over several seeds and return aggregate accuracy.

    Parameters
    ----------
    runs : int
        Number of independent seeded streams to evaluate and average over.
    packets : int
        Benign packet budget per stream (attacks are injected on top).
    noise : bool
        When set (the default), mix in benign attack-shaped bursts so the
        false-positive measurement is meaningful.
    factory : DetectorFactory | None
        Builds the detector set for each run. Defaults to the standard
        fixed-threshold detectors; pass :func:`adaptive_detectors` to evaluate
        the adaptive configuration.
    """
    build = factory or default_detectors
    result = BenchmarkResult(runs=runs)
    for seed in range(runs):
        _run_once(
            seed=seed, packets=packets, noise=noise, factory=build, result=result
        )
    return result


__all__ = [
    "BenchmarkResult",
    "RuleScore",
    "adaptive_detectors",
    "default_detectors",
    "run_benchmark",
]
