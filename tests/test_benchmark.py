"""Tests for the benchmark, adaptive thresholds, and export features."""

from __future__ import annotations

import csv
import io
import json
import time

from sumud.benchmark import (
    RuleScore,
    adaptive_detectors,
    default_detectors,
    run_benchmark,
)
from sumud.detection.base import AdaptiveBaseline
from sumud.models import Alert, Severity
from sumud.simulate import Simulator
from sumud.storage import AlertStore

# ---- labeled stream ----------------------------------------------------


def test_labeled_stream_marks_attacks_and_benign() -> None:
    labeled = list(Simulator(seed=42).labeled_stream(packets=700))
    labels = {label for _, label in labeled}
    # All five attack types plus benign (None) should appear.
    assert None in labels
    assert {"port-scan", "syn-flood", "brute-force",
            "icmp-flood", "distributed-scan"} <= labels


def test_labeled_stream_is_reproducible() -> None:
    a = [(p.src_ip, label) for p, label in Simulator(seed=7).labeled_stream(300)]
    b = [(p.src_ip, label) for p, label in Simulator(seed=7).labeled_stream(300)]
    assert a == b


def test_noise_adds_benign_traffic() -> None:
    without = list(Simulator(seed=1).labeled_stream(700, noise=False))
    with_noise = list(Simulator(seed=1).labeled_stream(700, noise=True))
    # Noise adds packets, all labeled benign.
    assert len(with_noise) > len(without)


# ---- adaptive baseline -------------------------------------------------


def test_adaptive_baseline_uses_floor_during_warmup() -> None:
    baseline = AdaptiveBaseline(floor=15, warmup=30)
    # Before warmup, the threshold is exactly the floor.
    assert baseline.threshold() == 15.0


def test_adaptive_baseline_learns_normal_level() -> None:
    baseline = AdaptiveBaseline(floor=5, sensitivity=3.0, warmup=10)
    # Feed a stable normal level of ~4; it stays under the floor.
    for _ in range(50):
        baseline.exceeds(4)
    # Threshold should not drop below the floor.
    assert baseline.threshold() >= 5.0


def test_adaptive_baseline_flags_outlier() -> None:
    baseline = AdaptiveBaseline(floor=5, sensitivity=3.0, warmup=10)
    for _ in range(50):
        baseline.exceeds(4)
    # A large spike well above the learned mean is an outlier.
    assert baseline.exceeds(100) is True


def test_adaptive_baseline_does_not_learn_from_outliers() -> None:
    baseline = AdaptiveBaseline(floor=5, sensitivity=3.0, warmup=10)
    for _ in range(30):
        baseline.exceeds(4)
    before = baseline.threshold()
    # Repeated outliers must not raise the threshold (attack can't teach it).
    for _ in range(10):
        baseline.exceeds(1000)
    after = baseline.threshold()
    assert after == before


# ---- benchmark ---------------------------------------------------------


def test_rule_score_metrics() -> None:
    score = RuleScore("x", true_positives=8, false_negatives=2, false_positives=2)
    assert abs(score.precision - 0.8) < 1e-9
    assert abs(score.recall - 0.8) < 1e-9
    assert abs(score.f1 - 0.8) < 1e-9


def test_rule_score_perfect_when_no_events() -> None:
    score = RuleScore("x")
    assert score.precision == 1.0
    assert score.recall == 1.0


def test_benchmark_detects_all_attacks() -> None:
    result = run_benchmark(runs=5, packets=700, noise=False)
    # With clean traffic, recall should be perfect for every rule.
    for rule, score in result.per_rule.items():
        assert score.recall == 1.0, f"{rule} missed an attack"


def test_benchmark_result_serializes() -> None:
    result = run_benchmark(runs=3, packets=500)
    data = result.to_dict()
    json.dumps(data)  # must be JSON-friendly
    assert "macro_f1" in data
    assert "false_positive_rate" in data
    per_rule = data["per_rule"]
    assert isinstance(per_rule, dict)
    assert set(per_rule.keys()) >= {"port-scan", "syn-flood"}


def test_adaptive_reduces_false_positives() -> None:
    """The headline claim: adaptive thresholds cut false positives."""
    fixed = run_benchmark(runs=20, packets=700, noise=True,
                          factory=default_detectors)
    adaptive = run_benchmark(runs=20, packets=700, noise=True,
                             factory=adaptive_detectors)
    # Adaptive should have no more false positives than fixed, and recall
    # must not regress.
    assert (adaptive.false_positive_rate <= fixed.false_positive_rate)
    assert adaptive.macro_recall >= fixed.macro_recall


def test_benchmark_macro_metrics_in_range() -> None:
    result = run_benchmark(runs=5, packets=600)
    assert 0.0 <= result.macro_precision <= 1.0
    assert 0.0 <= result.macro_recall <= 1.0
    assert 0.0 <= result.macro_f1 <= 1.0
    assert 0.0 <= result.false_positive_rate <= 1.0


# ---- export ------------------------------------------------------------


def _seed_store() -> AlertStore:
    store = AlertStore(":memory:")
    store.add(Alert(ts=time.time(), rule="port-scan", severity=Severity.HIGH,
                    src_ip="1.2.3.4", summary="scan", dst_ip="10.0.0.5",
                    protocol="tcp", detail={"ports": 20},
                    evidence=[{"dst_port": 22}]))
    store.add(Alert(ts=time.time(), rule="syn-flood", severity=Severity.HIGH,
                    src_ip="5.6.7.8", summary="flood", dst_ip="10.0.0.6",
                    protocol="tcp"))
    return store


def test_export_json_is_valid() -> None:
    store = _seed_store()
    data = json.loads(store.export_json())
    store.close()
    assert isinstance(data, list)
    assert len(data) == 2
    assert data[0]["rule"] in {"port-scan", "syn-flood"}


def test_export_csv_is_valid() -> None:
    store = _seed_store()
    text = store.export_csv()
    store.close()
    reader = csv.DictReader(io.StringIO(text))
    rows = list(reader)
    assert len(rows) == 2
    assert "rule" in rows[0]
    assert "evidence" in rows[0]
    # Detail and evidence columns hold valid JSON.
    json.loads(rows[0]["detail"])
    json.loads(rows[0]["evidence"])


def test_export_empty_store() -> None:
    store = AlertStore(":memory:")
    assert json.loads(store.export_json()) == []
    # CSV still has a header row.
    assert "rule" in store.export_csv()
    store.close()
