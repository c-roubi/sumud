"""Tests for the alert store and the knowledge base."""

from __future__ import annotations

import time

from sumud.knowledge import all_rules, knowledge_for
from sumud.models import Alert, Severity
from sumud.storage import AlertStore


def _alert(rule: str = "port-scan", severity: Severity = Severity.HIGH,
           src: str = "203.0.113.66") -> Alert:
    return Alert(
        ts=time.time(),
        rule=rule,
        severity=severity,
        src_ip=src,
        summary=f"{rule} from {src}",
        detail={"k": "v"},
        dst_ip="10.0.0.5",
        protocol="tcp",
        evidence=[{"src_ip": src, "dst_port": 22, "flags": ["S"]}],
    )


# ---- storage -----------------------------------------------------------


def test_add_and_get_roundtrip() -> None:
    store = AlertStore(":memory:")
    alert_id = store.add(_alert())
    assert alert_id > 0
    got = store.get(alert_id)
    assert got is not None
    assert got.rule == "port-scan"
    assert got.dst_ip == "10.0.0.5"
    assert got.protocol == "tcp"
    assert got.detail == {"k": "v"}
    assert got.evidence[0]["dst_port"] == 22
    store.close()


def test_get_missing_returns_none() -> None:
    store = AlertStore(":memory:")
    assert store.get(999) is None
    store.close()


def test_count_reflects_inserts() -> None:
    store = AlertStore(":memory:")
    for _ in range(5):
        store.add(_alert())
    assert store.count() == 5
    store.close()


def test_query_filters_by_rule() -> None:
    store = AlertStore(":memory:")
    store.add(_alert(rule="port-scan"))
    store.add(_alert(rule="syn-flood"))
    store.add(_alert(rule="port-scan"))
    results = store.query(rule="port-scan")
    assert len(results) == 2
    assert all(r.rule == "port-scan" for r in results)
    store.close()


def test_query_filters_by_severity_and_source() -> None:
    store = AlertStore(":memory:")
    store.add(_alert(severity=Severity.HIGH, src="1.1.1.1"))
    store.add(_alert(severity=Severity.MEDIUM, src="2.2.2.2"))
    high = store.query(severity="high")
    assert len(high) == 1
    from_src = store.query(src_ip="2.2.2.2")
    assert len(from_src) == 1
    assert from_src[0].src_ip == "2.2.2.2"
    store.close()


def test_query_orders_newest_first() -> None:
    store = AlertStore(":memory:")
    first = store.add(_alert(src="1.1.1.1"))
    second = store.add(_alert(src="2.2.2.2"))
    results = store.query()
    assert results[0].id == second
    assert results[1].id == first
    store.close()


def test_query_respects_limit() -> None:
    store = AlertStore(":memory:")
    for _ in range(10):
        store.add(_alert())
    assert len(store.query(limit=3)) == 3
    store.close()


def test_stats_aggregates_correctly() -> None:
    store = AlertStore(":memory:")
    store.add(_alert(rule="port-scan", severity=Severity.HIGH, src="1.1.1.1"))
    store.add(_alert(rule="port-scan", severity=Severity.HIGH, src="1.1.1.1"))
    store.add(_alert(rule="brute-force", severity=Severity.MEDIUM, src="2.2.2.2"))

    stats = store.stats()
    assert stats["total"] == 3
    assert stats["by_rule"]["port-scan"] == 2
    assert stats["by_rule"]["brute-force"] == 1
    assert stats["by_severity"]["high"] == 2
    assert stats["by_severity"]["medium"] == 1
    # Severity keys always present in ranked order, even when zero.
    assert set(stats["by_severity"].keys()) == {"info", "low", "medium", "high"}
    # Top sources sorted by count.
    assert stats["top_sources"][0] == {"src_ip": "1.1.1.1", "count": 2}
    store.close()


def test_clear_empties_store() -> None:
    store = AlertStore(":memory:")
    store.add(_alert())
    store.clear()
    assert store.count() == 0
    store.close()


def test_persists_to_file(tmp_path: object) -> None:
    from pathlib import Path
    assert isinstance(tmp_path, Path)
    db = tmp_path / "alerts.db"
    store = AlertStore(db)
    store.add(_alert())
    store.close()
    # Reopen and confirm the alert survived.
    store2 = AlertStore(db)
    assert store2.count() == 1
    store2.close()


# ---- knowledge ---------------------------------------------------------


def test_knowledge_exists_for_every_detector_rule() -> None:
    from sumud.detection import DEFAULT_DETECTORS

    for detector_cls in DEFAULT_DETECTORS:
        rule = detector_cls.rule
        knowledge = knowledge_for(rule)
        assert knowledge is not None, f"missing knowledge for {rule}"
        assert knowledge.what
        assert knowledge.how
        assert knowledge.detection
        assert knowledge.mitigations


def test_knowledge_unknown_rule_returns_none() -> None:
    assert knowledge_for("nonexistent-rule") is None


def test_knowledge_to_dict_is_json_friendly() -> None:
    import json

    k = knowledge_for("port-scan")
    assert k is not None
    data = k.to_dict()
    json.dumps(data)  # must not raise
    assert isinstance(data["mitigations"], list)
    assert isinstance(data["references"], list)


def test_all_rules_covers_defaults() -> None:
    from sumud.detection import DEFAULT_DETECTORS

    rules = set(all_rules())
    for detector_cls in DEFAULT_DETECTORS:
        assert detector_cls.rule in rules
