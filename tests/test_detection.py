from __future__ import annotations

import time

from sumud.detection import (
    BruteForceDetector,
    PortScanDetector,
    SynFloodDetector,
)
from sumud.engine import Engine
from sumud.models import Packet, Severity
from sumud.simulate import Simulator


def _syn(src: str, dst: str, port: int, ts: float) -> Packet:
    return Packet(ts=ts, src_ip=src, dst_ip=dst, protocol="tcp",
                  src_port=50000, dst_port=port, flags=frozenset({"S"}))


# ---- port scan ---------------------------------------------------------

def test_port_scan_fires_over_threshold() -> None:
    det = PortScanDetector(window_seconds=5.0, distinct_ports=15)
    t = time.time()
    alerts = [det.inspect(_syn("1.1.1.1", "10.0.0.5", p, t + p * 0.001))
              for p in range(1, 20)]
    fired = [a for a in alerts if a is not None]
    assert len(fired) == 1
    assert fired[0].rule == "port-scan"
    assert fired[0].severity is Severity.HIGH


def test_port_scan_quiet_below_threshold() -> None:
    det = PortScanDetector(window_seconds=5.0, distinct_ports=15)
    t = time.time()
    fired = [det.inspect(_syn("1.1.1.1", "10.0.0.5", p, t + p * 0.001))
             for p in range(1, 10)]
    assert all(a is None for a in fired)


def test_port_scan_ignores_established_traffic() -> None:
    det = PortScanDetector(distinct_ports=3)
    t = time.time()
    for p in range(1, 10):
        pkt = Packet(ts=t, src_ip="1.1.1.1", dst_ip="10.0.0.5",
                     protocol="tcp", dst_port=p, flags=frozenset({"S", "A"}))
        assert det.inspect(pkt) is None


# ---- syn flood ---------------------------------------------------------

def test_syn_flood_fires() -> None:
    det = SynFloodDetector(window_seconds=2.0, syn_threshold=100)
    t = time.time()
    fired = [det.inspect(_syn("9.9.9.9", "10.0.0.5", 80, t + i * 0.001))
             for i in range(120)]
    hits = [a for a in fired if a is not None]
    assert len(hits) == 1
    assert hits[0].rule == "syn-flood"


# ---- brute force -------------------------------------------------------

def test_brute_force_fires_on_ssh() -> None:
    det = BruteForceDetector(window_seconds=10.0, attempt_threshold=20)
    t = time.time()
    fired = [det.inspect(_syn("2.2.2.2", "10.0.0.5", 22, t + i * 0.01))
             for i in range(25)]
    hits = [a for a in fired if a is not None]
    assert len(hits) == 1
    assert hits[0].detail["service"] == "ssh"


def test_brute_force_ignores_non_auth_ports() -> None:
    det = BruteForceDetector(attempt_threshold=5)
    t = time.time()
    fired = [det.inspect(_syn("2.2.2.2", "10.0.0.5", 12345, t + i * 0.01))
             for i in range(20)]
    assert all(a is None for a in fired)


# ---- engine over simulation -------------------------------------------

def test_engine_detects_all_scenarios_in_simulation() -> None:
    engine = Engine()
    sim = Simulator(seed=42)
    seen: list[str] = []
    engine.run(sim.stream(packets=400), on_alert=lambda a: seen.append(a.rule))
    # Every injected scenario should be caught at least once.
    assert "port-scan" in seen
    assert "syn-flood" in seen
    assert "brute-force" in seen
    assert engine.stats.alerts == len(seen)
    assert engine.stats.packets > 400  # benign + attack packets


def test_engine_is_reproducible_with_seed() -> None:
    def run() -> int:
        e = Engine()
        e.run(Simulator(seed=7).stream(packets=300))
        return e.stats.alerts
    assert run() == run()
