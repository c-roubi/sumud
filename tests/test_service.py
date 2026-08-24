"""Tests for the long-running service supervisor."""

from __future__ import annotations

import threading
import time

from sumud.models import Alert, Severity
from sumud.service import Service, ServiceConfig, _Pruner
from sumud.storage import AlertStore


def test_config_defaults() -> None:
    config = ServiceConfig()
    assert config.host == "127.0.0.1"
    assert config.port == 8000
    assert config.retention_days == 30
    assert config.simulate is False


def test_restart_budget_allows_then_exhausts() -> None:
    service = Service(ServiceConfig())
    # With no prior restarts, more are allowed.
    assert service._should_keep_restarting() is True
    # Simulate hitting the limit.
    now = time.monotonic()
    service._restart_times = [now] * 5
    assert service._should_keep_restarting() is False


def test_restart_budget_forgets_old_failures() -> None:
    service = Service(ServiceConfig())
    # Failures far in the past should not count against the budget.
    old = time.monotonic() - 10_000
    service._restart_times = [old] * 5
    assert service._should_keep_restarting() is True


def test_backoff_grows_with_failures() -> None:
    service = Service(ServiceConfig())
    service._restart_times = []
    first = service._backoff_seconds()
    service._restart_times = [time.monotonic()] * 3
    later = service._backoff_seconds()
    assert later > first


def test_backoff_is_capped() -> None:
    service = Service(ServiceConfig())
    service._restart_times = [time.monotonic()] * 50
    assert service._backoff_seconds() <= 60.0


def _seed_old_and_new(store: AlertStore) -> None:
    now = time.time()
    old_ts = now - 40 * 86400  # 40 days old
    new_ts = now - 1 * 86400  # 1 day old
    for ts in (old_ts, old_ts, new_ts):
        alert = Alert(
            ts=ts, rule="port-scan", severity=Severity.HIGH,
            src_ip="1.2.3.4", summary="test",
        )
        # add() uses the alert's own ts.
        store.add(alert)


def test_pruner_removes_old_alerts(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    db = tmp_path / "prune.db"
    store = AlertStore(db)
    _seed_old_and_new(store)
    assert store.count() == 3
    store.close()

    config = ServiceConfig(db_path=str(db), retention_days=30)
    pruner = _Pruner(config, threading.Event())
    removed = pruner._prune_once()
    assert removed == 2  # the two 40-day-old alerts

    store2 = AlertStore(db)
    assert store2.count() == 1  # only the recent one remains
    store2.close()


def test_pruner_disabled_when_retention_zero(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    db = tmp_path / "noprune.db"
    store = AlertStore(db)
    _seed_old_and_new(store)
    store.close()

    config = ServiceConfig(db_path=str(db), retention_days=0)
    stop = threading.Event()
    pruner = _Pruner(config, stop)
    # Run the thread briefly; with retention 0 it should exit immediately
    # without pruning anything.
    pruner.start()
    pruner.join(timeout=2.0)

    store2 = AlertStore(db)
    assert store2.count() == 3  # nothing pruned
    store2.close()


def test_service_stops_on_event() -> None:
    """The service loop must exit promptly when its stop event is set."""
    config = ServiceConfig(simulate=True, port=8137, db_path=":memory:")
    service = Service(config)

    # Run the service in a thread, then ask it to stop.
    result: dict[str, int] = {}

    def run() -> None:
        result["code"] = service.run()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    time.sleep(3.0)  # let it start the worker
    service._stop.set()
    thread.join(timeout=10.0)
    assert not thread.is_alive(), "service did not stop promptly"
    assert result.get("code") == 0


def test_build_source_simulate() -> None:
    config = ServiceConfig(simulate=True)
    service = Service(config)
    source = service._build_source()
    # Should be an iterator of packets.
    packet = next(iter(source))  # type: ignore[call-overload]
    assert packet.protocol in {"tcp", "udp", "icmp"}
