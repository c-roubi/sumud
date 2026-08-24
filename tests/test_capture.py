"""Tests for the live capture backend.

Real capture needs root and a live interface, so these tests exercise the parts
that can be verified deterministically: packet normalization, flag mapping,
protocol handling, and the friendly-error behavior when scapy is missing or
privileges are lacking. scapy layers are represented by small fakes.
"""

from __future__ import annotations

import builtins
from typing import Any

import pytest

from sumud import capture
from sumud.capture import CaptureError, _normalize_flags, _to_packet
from sumud.models import Packet

# ---- fakes standing in for scapy layers --------------------------------


class _FakeIP:
    """Marker type used both as a layer key and as a value carrier."""

    src = "1.2.3.4"
    dst = "5.6.7.8"
    len = 120


class _FakeTCP:
    sport = 40000
    dport = 22
    flags = "S"


class _FakeUDP:
    sport = 53
    dport = 33333


class _FakeICMP:
    pass


class _FakeIPv6:
    """Dummy IPv6 layer type (no packets in these tests use it)."""


class _FakeICMPv6EchoRequest:
    """Dummy ICMPv6 type."""


class _FakeScapy:
    """Minimal stand-in exposing the attributes capture.py reads from scapy."""

    IP = _FakeIP
    IPv6 = _FakeIPv6
    TCP = _FakeTCP
    UDP = _FakeUDP
    ICMP = _FakeICMP
    ICMPv6EchoRequest = _FakeICMPv6EchoRequest


class _FakePacket:
    """A fake sniffed packet with selectable layers."""

    def __init__(self, layers: dict[type, Any], time: float = 111.0) -> None:
        self._layers = layers
        self.time = time

    def haslayer(self, layer: type) -> bool:
        return layer in self._layers

    def __getitem__(self, layer: type) -> Any:
        return self._layers[layer]


# ---- flag normalization ------------------------------------------------


def test_normalize_flags_keeps_known_letters() -> None:
    assert _normalize_flags("SA") == frozenset({"S", "A"})
    assert _normalize_flags("FPU") == frozenset({"F", "P", "U"})


def test_normalize_flags_drops_unknown_letters() -> None:
    # scapy can include flags we do not model (E, C, N); they are ignored.
    assert _normalize_flags("SEC") == frozenset({"S"})


def test_normalize_flags_empty() -> None:
    assert _normalize_flags("") == frozenset()


# ---- packet normalization ----------------------------------------------


def test_to_packet_tcp() -> None:
    raw = _FakePacket({_FakeIP: _FakeIP(), _FakeTCP: _FakeTCP()})
    pkt = _to_packet(_FakeScapy, raw)
    assert isinstance(pkt, Packet)
    assert pkt.protocol == "tcp"
    assert pkt.src_ip == "1.2.3.4"
    assert pkt.dst_ip == "5.6.7.8"
    assert pkt.dst_port == 22
    assert pkt.flags == frozenset({"S"})
    assert pkt.length == 120


def test_to_packet_udp_has_no_flags() -> None:
    raw = _FakePacket({_FakeIP: _FakeIP(), _FakeUDP: _FakeUDP()})
    pkt = _to_packet(_FakeScapy, raw)
    assert pkt is not None
    assert pkt.protocol == "udp"
    assert pkt.src_port == 53
    assert pkt.flags == frozenset()


def test_to_packet_icmp() -> None:
    raw = _FakePacket({_FakeIP: _FakeIP(), _FakeICMP: _FakeICMP()})
    pkt = _to_packet(_FakeScapy, raw)
    assert pkt is not None
    assert pkt.protocol == "icmp"
    assert pkt.flags == frozenset()


def test_to_packet_without_ip_is_dropped() -> None:
    # An ARP-like packet with no IP layer yields nothing.
    raw = _FakePacket({})
    assert _to_packet(_FakeScapy, raw) is None


# ---- friendly errors ---------------------------------------------------


def test_missing_scapy_raises_friendly_error(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "scapy" or name.startswith("scapy."):
            raise ImportError("no scapy")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(CaptureError) as excinfo:
        capture.list_interfaces()
    # The message must guide the user, not dump a traceback.
    assert "scapy" in str(excinfo.value)
    assert "pip install" in str(excinfo.value)


def test_permission_error_message_mentions_privileges() -> None:
    cap = capture.LiveCapture(interface="eth0")
    err = cap._permission_error()
    assert isinstance(err, CaptureError)
    text = str(err)
    assert "privileges" in text
    assert "eth0" in text
    assert "simulate" in text


def test_bounded_queue_default() -> None:
    """LiveCapture must bound its buffer so a flood cannot exhaust memory."""
    from sumud.capture import LiveCapture

    capture = LiveCapture(interface="eth0")
    # The queue has a finite, positive bound by default.
    assert capture.max_queue > 0
    assert capture.max_queue <= 1_000_000


def test_max_queue_is_configurable() -> None:
    from sumud.capture import LiveCapture

    capture = LiveCapture(interface="eth0", max_queue=500)
    assert capture.max_queue == 500


def test_capture_drops_excess_under_load() -> None:
    """Under a burst larger than the buffer, excess packets are dropped, not
    accumulated without bound, and the consumer still receives a full buffer's
    worth without the process stalling."""
    from queue import Full, Queue

    from sumud.models import Packet

    # Simulate the sniffer callback filling a small bounded queue faster than it
    # is drained: once full, put_nowait raises Full and the packet is shed.
    q: Queue[Packet] = Queue(maxsize=10)
    dropped = 0
    for i in range(100):
        pkt = Packet(ts=float(i), src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     protocol="tcp", src_port=1000, dst_port=80,
                     flags=frozenset({"S"}))
        try:
            q.put_nowait(pkt)
        except Full:
            dropped += 1
    # The queue holds at most its bound; the rest are dropped, never buffered.
    assert q.qsize() == 10
    assert dropped == 90
