"""Tests for the new detectors and IPv6 capture normalization."""

from __future__ import annotations

import time

from sumud.detection.distributed_scan import DistributedScanDetector, _subnet24
from sumud.detection.icmp_flood import IcmpFloodDetector
from sumud.engine import Engine
from sumud.models import Packet, Severity
from sumud.simulate import Simulator

# ---- helpers -----------------------------------------------------------


def _icmp(src: str, dst: str, ts: float) -> Packet:
    return Packet(ts=ts, src_ip=src, dst_ip=dst, protocol="icmp",
                  flags=frozenset())


def _syn(src: str, dst: str, port: int, ts: float) -> Packet:
    return Packet(ts=ts, src_ip=src, dst_ip=dst, protocol="tcp",
                  src_port=50000, dst_port=port, flags=frozenset({"S"}))


# ---- ICMP flood --------------------------------------------------------


def test_icmp_flood_fires_over_threshold() -> None:
    det = IcmpFloodDetector(window_seconds=3.0, packet_threshold=50)
    t = time.time()
    alerts = [det.inspect(_icmp("9.9.9.9", "10.0.0.5", t + i * 0.001))
              for i in range(60)]
    hits = [a for a in alerts if a is not None]
    assert len(hits) == 1
    assert hits[0].rule == "icmp-flood"
    assert hits[0].severity is Severity.HIGH


def test_icmp_flood_quiet_below_threshold() -> None:
    det = IcmpFloodDetector(window_seconds=3.0, packet_threshold=100)
    t = time.time()
    alerts = [det.inspect(_icmp("9.9.9.9", "10.0.0.5", t + i * 0.001))
              for i in range(50)]
    assert all(a is None for a in alerts)


def test_icmp_flood_ignores_tcp() -> None:
    det = IcmpFloodDetector(packet_threshold=5)
    t = time.time()
    alerts = [det.inspect(_syn("1.1.1.1", "10.0.0.5", 80, t + i * 0.001))
              for i in range(20)]
    assert all(a is None for a in alerts)


def test_icmp_flood_fires_only_once() -> None:
    """After firing, the detector must not spam repeated alerts."""
    det = IcmpFloodDetector(window_seconds=10.0, packet_threshold=20)
    t = time.time()
    alerts = [det.inspect(_icmp("9.9.9.9", "10.0.0.5", t + i * 0.001))
              for i in range(100)]
    hits = [a for a in alerts if a is not None]
    assert len(hits) == 1


# ---- distributed scan --------------------------------------------------


def test_subnet24_extracts_network() -> None:
    assert _subnet24("203.0.113.66") == "203.0.113.0/24"
    assert _subnet24("10.0.0.5") == "10.0.0.0/24"


def test_subnet24_returns_none_for_ipv6() -> None:
    assert _subnet24("2001:db8::1") is None


def test_distributed_scan_fires_over_threshold() -> None:
    det = DistributedScanDetector(window_seconds=30.0, distinct_pairs=20)
    t = time.time()
    # Simulate 5 bots in 10.0.0.0/24, each touching several (host, port) pairs.
    alerts = []
    hosts = ["192.168.1.100", "192.168.1.50", "192.168.1.75"]
    for i in range(30):
        bot = f"10.0.0.{(i % 5) + 1}"
        target = hosts[i % len(hosts)]
        port = 1000 + i
        pkt = Packet(ts=t + i * 0.01, src_ip=bot, dst_ip=target,
                     protocol="tcp", src_port=50000,
                     dst_port=port, flags=frozenset({"S"}))
        result = det.inspect(pkt)
        if result is not None:
            alerts.append(result)
    assert len(alerts) == 1
    assert alerts[0].rule == "distributed-scan"
    assert alerts[0].severity is Severity.HIGH
    assert "10.0.0.0/24" in alerts[0].src_ip


def test_distributed_scan_ignores_ack_traffic() -> None:
    """Established-session packets must not count toward distributed scan."""
    det = DistributedScanDetector(distinct_pairs=5)
    t = time.time()
    alerts = []
    for i in range(50):
        pkt = Packet(ts=t + i * 0.01, src_ip=f"10.0.0.{i % 10 + 1}",
                     dst_ip="192.168.1.1", protocol="tcp",
                     src_port=50000, dst_port=80,
                     flags=frozenset({"S", "A"}))  # SYN+ACK = established
        r = det.inspect(pkt)
        if r is not None:
            alerts.append(r)
    assert not alerts


def test_distributed_scan_ignores_ipv6() -> None:
    det = DistributedScanDetector(distinct_pairs=2)
    t = time.time()
    pkt = Packet(ts=t, src_ip="2001:db8::1", dst_ip="2001:db8::2",
                 protocol="tcp", src_port=50000, dst_port=80,
                 flags=frozenset({"S"}))
    assert det.inspect(pkt) is None


# ---- engine integrates new detectors -----------------------------------


def test_engine_detects_icmp_flood_in_simulation() -> None:
    engine = Engine()
    sim = Simulator(seed=99)
    seen: list[str] = []
    engine.run(sim.stream(packets=700), on_alert=lambda a: seen.append(a.rule))
    assert "icmp-flood" in seen


def test_engine_detects_distributed_scan_in_simulation() -> None:
    engine = Engine()
    sim = Simulator(seed=99)
    seen: list[str] = []
    engine.run(sim.stream(packets=700), on_alert=lambda a: seen.append(a.rule))
    assert "distributed-scan" in seen


# ---- IPv6 capture normalization ----------------------------------------


def test_capture_normalizes_ipv6_tcp() -> None:
    """Packet normalization must work for IPv6 TCP without raising."""
    from sumud.capture import _to_packet

    try:
        pass  # import check only
    except ImportError:  # pragma: no cover
        return  # scapy not installed in this env - skip

    class _FakeIPv6:
        src = "2001:db8::1"
        dst = "2001:db8::2"
        plen = 40

    class _FakeTCP:
        sport = 12345
        dport = 22
        flags = "S"

    class _FakeScapy:
        IP = type("IP", (), {})       # dummy, no IPv4 layer
        IPv6 = _FakeIPv6
        TCP = _FakeTCP
        UDP = type("UDP", (), {})
        ICMP = type("ICMP", (), {})
        ICMPv6EchoRequest = type("ICMPv6EchoRequest", (), {})

    class _FakePacket:
        time = 111.0
        def haslayer(self, layer: type) -> bool:
            return layer in (_FakeIPv6, _FakeTCP)
        def __getitem__(self, layer: type) -> object:
            if layer is _FakeIPv6:
                return _FakeIPv6()
            return _FakeTCP()

    pkt = _to_packet(_FakeScapy, _FakePacket())
    assert pkt is not None
    assert pkt.protocol == "tcp"
    assert pkt.src_ip == "2001:db8::1"
    assert pkt.dst_ip == "2001:db8::2"
    assert pkt.dst_port == 22
    assert "S" in pkt.flags


# ---- evidence enrichment -----------------------------------------------


def test_alerts_carry_evidence_and_target() -> None:
    """Every detector should attach evidence packets and target info."""
    from sumud.detection import PortScanDetector

    det = PortScanDetector(window_seconds=5.0, distinct_ports=10)
    t = time.time()
    alert = None
    for port in range(1, 20):
        pkt = Packet(ts=t + port * 0.01, src_ip="9.9.9.9", dst_ip="10.0.0.5",
                     protocol="tcp", src_port=50000, dst_port=port,
                     flags=frozenset({"S"}))
        result = det.inspect(pkt)
        if result is not None:
            alert = result
            break
    assert alert is not None
    assert alert.dst_ip == "10.0.0.5"
    assert alert.protocol == "tcp"
    assert len(alert.evidence) > 0
    # Evidence records must be JSON-friendly dicts with the expected keys.
    ev = alert.evidence[0]
    assert "src_ip" in ev
    assert "dst_port" in ev
    assert "flags" in ev


def test_evidence_is_bounded() -> None:
    """The evidence sample must stay small even after many packets."""
    from sumud.detection import SynFloodDetector

    det = SynFloodDetector(window_seconds=5.0, syn_threshold=50)
    t = time.time()
    alert = None
    for i in range(200):
        pkt = Packet(ts=t + i * 0.001, src_ip="9.9.9.9", dst_ip="10.0.0.5",
                     protocol="tcp", src_port=50000 + i, dst_port=80,
                     flags=frozenset({"S"}))
        result = det.inspect(pkt)
        if result is not None:
            alert = result
            break
    assert alert is not None
    # Default sample size is 8; evidence must not grow unbounded.
    assert len(alert.evidence) <= 8


# ---- adaptive port scan ------------------------------------------------


def test_port_scan_adaptive_still_detects_real_scan() -> None:
    from sumud.detection import PortScanDetector

    det = PortScanDetector(window_seconds=5.0, distinct_ports=15, adaptive=True)
    t = time.time()
    alert = None
    for port in range(1, 40):
        pkt = Packet(ts=t + port * 0.01, src_ip="9.9.9.9", dst_ip="10.0.0.5",
                     protocol="tcp", src_port=50000, dst_port=port,
                     flags=frozenset({"S"}))
        result = det.inspect(pkt)
        if result is not None:
            alert = result
            break
    assert alert is not None
    assert alert.rule == "port-scan"


def test_port_scan_adaptive_and_fixed_both_work() -> None:
    from sumud.detection import PortScanDetector

    for adaptive in (True, False):
        det = PortScanDetector(distinct_ports=10, adaptive=adaptive)
        t = time.time()
        fired = False
        for port in range(1, 25):
            pkt = Packet(ts=t + port * 0.01, src_ip="8.8.8.8",
                         dst_ip="10.0.0.5", protocol="tcp", src_port=50000,
                         dst_port=port, flags=frozenset({"S"}))
            if det.inspect(pkt) is not None:
                fired = True
                break
        assert fired, f"adaptive={adaptive} failed to detect obvious scan"
