"""Simulation backend.

Generates a stream of normalized :class:`Packet` objects: mostly benign traffic
with attack scenarios mixed in on demand. This makes the tool demonstrable
anywhere (in a talk, a screen recording, or CI) without raw-socket privileges
or a real attacker on the wire.

The generator is seedable so runs are reproducible.
"""

from __future__ import annotations

import random
import time
from collections.abc import Iterator

from sumud.models import Packet

_BENIGN_PORTS = (80, 443, 53, 123, 993, 587)
_LOCAL_HOSTS = ("10.0.0.5", "10.0.0.8", "10.0.0.11", "10.0.0.20")

# A /24 block of simulated botnet IPs for distributed-scan injection.
_BOTNET_SUBNET = "198.51.100"


class Simulator:
    """Produces benign traffic interleaved with optional attacks.

    Parameters
    ----------
    seed : int | None
        Seed for reproducible output.
    speed : float
        Timestamp spacing multiplier; 1.0 means realistic pacing, lower is
        faster. Timestamps are virtual, so simulation never actually sleeps.
    """

    def __init__(self, seed: int | None = None, speed: float = 1.0) -> None:
        self._rng = random.Random(seed)
        self._speed = speed
        self._t = time.time()

    def _tick(self, dt: float = 0.01) -> float:
        self._t += dt * self._speed
        return self._t

    # ---- traffic primitives -------------------------------------------

    def _benign(self) -> Packet:
        src = self._rng.choice(_LOCAL_HOSTS)
        dst = self._rng.choice(_LOCAL_HOSTS)
        port = self._rng.choice(_BENIGN_PORTS)
        # A normal established-looking packet (SYN+ACK or PSH+ACK).
        flags = self._rng.choice((frozenset({"S", "A"}), frozenset({"P", "A"})))
        return Packet(ts=self._tick(), src_ip=src, dst_ip=dst,
                      protocol="tcp", src_port=self._rng.randint(40000, 65000),
                      dst_port=port, flags=flags,
                      length=self._rng.randint(60, 1400))

    def _port_scan(self, attacker: str, target: str,
                   ports: int = 30) -> Iterator[Packet]:
        for p in range(1, ports + 1):
            yield Packet(ts=self._tick(0.002), src_ip=attacker, dst_ip=target,
                         protocol="tcp",
                         src_port=self._rng.randint(40000, 65000),
                         dst_port=p, flags=frozenset({"S"}), length=60)

    def _syn_flood(self, attacker: str, target: str,
                   count: int = 150) -> Iterator[Packet]:
        for _ in range(count):
            yield Packet(ts=self._tick(0.0005), src_ip=attacker, dst_ip=target,
                         protocol="tcp",
                         src_port=self._rng.randint(1024, 65000),
                         dst_port=80, flags=frozenset({"S"}), length=60)

    def _brute_force(self, attacker: str, target: str,
                     port: int = 22, count: int = 25) -> Iterator[Packet]:
        for _ in range(count):
            yield Packet(ts=self._tick(0.05), src_ip=attacker, dst_ip=target,
                         protocol="tcp",
                         src_port=self._rng.randint(40000, 65000),
                         dst_port=port, flags=frozenset({"S"}), length=60)

    def _icmp_flood(self, attacker: str, target: str,
                    count: int = 120) -> Iterator[Packet]:
        """Ping flood: rapid ICMP packets from one source to overwhelm the target."""
        for _ in range(count):
            yield Packet(ts=self._tick(0.0002), src_ip=attacker, dst_ip=target,
                         protocol="icmp", flags=frozenset(), length=84)

    def _benign_noise(self) -> Iterator[Packet]:
        """Emit benign traffic that superficially resembles an attack.

        This is the realistic hard case for a threshold detector: activity that
        looks attack-shaped but stays below every threshold, so a good detector
        must not alert on it. Used by the benchmark to apply false-positive
        pressure. Sources are drawn from a benign pool distinct from the
        attacker address.
        """
        noise_src = self._rng.choice(
            ("10.0.0.31", "10.0.0.42", "10.0.0.55", "10.0.0.66")
        )
        target = self._rng.choice(_LOCAL_HOSTS)
        kind = self._rng.choice(("partial-scan", "few-logins", "light-pings"))
        if kind == "partial-scan":
            # A handful of distinct ports - well under the scan threshold.
            for p in self._rng.sample(range(1, 1000), self._rng.randint(3, 8)):
                yield Packet(ts=self._tick(0.02), src_ip=noise_src, dst_ip=target,
                             protocol="tcp",
                             src_port=self._rng.randint(40000, 65000),
                             dst_port=p, flags=frozenset({"S"}), length=60)
        elif kind == "few-logins":
            # A few SSH attempts - a legitimate user mistyping a password.
            for _ in range(self._rng.randint(2, 6)):
                yield Packet(ts=self._tick(0.1), src_ip=noise_src, dst_ip=target,
                             protocol="tcp",
                             src_port=self._rng.randint(40000, 65000),
                             dst_port=22, flags=frozenset({"S"}), length=60)
        else:
            # A short burst of pings - normal diagnostics.
            for _ in range(self._rng.randint(3, 10)):
                yield Packet(ts=self._tick(0.05), src_ip=noise_src, dst_ip=target,
                             protocol="icmp", flags=frozenset(), length=84)

    def _distributed_scan(self, subnet: str, targets: tuple[str, ...],
                           pairs: int = 100) -> Iterator[Packet]:
        """Coordinated scan from a /24 subnet, each bot touching a few targets.

        Each individual bot sends only a handful of SYNs (well below the
        per-IP threshold), but collectively the subnet covers many
        (host, port) combinations, triggering the distributed-scan detector.
        """
        bots = [f"{subnet}.{i}" for i in range(1, 30)]
        for i in range(pairs):
            bot = bots[i % len(bots)]
            target = targets[i % len(targets)]
            port = self._rng.randint(1, 1024)
            yield Packet(ts=self._tick(0.008), src_ip=bot, dst_ip=target,
                         protocol="tcp",
                         src_port=self._rng.randint(40000, 65000),
                         dst_port=port, flags=frozenset({"S"}), length=60)

    # ---- public stream -------------------------------------------------

    def stream(
        self,
        packets: int = 500,
        scenarios: tuple[str, ...] = (
            "port-scan",
            "brute-force",
            "syn-flood",
            "icmp-flood",
            "distributed-scan",
        ),
    ) -> Iterator[Packet]:
        """Yield a mixed stream: benign traffic with attacks injected.

        Attacks are spaced through the stream so the dashboard shows quiet
        periods punctuated by clear incidents.
        """
        for packet, _label in self.labeled_stream(packets, scenarios):
            yield packet

    def labeled_stream(
        self,
        packets: int = 500,
        scenarios: tuple[str, ...] = (
            "port-scan",
            "brute-force",
            "syn-flood",
            "icmp-flood",
            "distributed-scan",
        ),
        noise: bool = False,
    ) -> Iterator[tuple[Packet, str | None]]:
        """Yield ``(packet, label)`` pairs, where the label is ground truth.

        The label is the attack scenario a packet belongs to, or ``None`` for
        benign traffic. This is the basis for benchmarking: the detector's
        output can be compared against these known labels to compute precision,
        recall, and the false-positive rate.

        When *noise* is set, benign but attack-shaped bursts are mixed in (all
        labeled ``None``). These stay under every threshold, so they must not
        raise alerts; they exist to make the benchmark's false-positive
        measurement meaningful rather than trivial.
        """
        attacker = "203.0.113.66"
        target = self._rng.choice(_LOCAL_HOSTS)
        # Positions (as fractions of the stream) where attacks begin.
        inject = {}
        slot_size = 0.15
        for i, name in enumerate(scenarios):
            pos = int(packets * (0.15 + slot_size * i))
            inject[pos] = name

        emitted = 0
        while emitted < packets:
            if emitted in inject:
                name = inject[emitted]
                if name == "port-scan":
                    for p in self._port_scan(attacker, target):
                        yield p, "port-scan"
                elif name == "syn-flood":
                    for p in self._syn_flood(attacker, target):
                        yield p, "syn-flood"
                elif name == "brute-force":
                    for p in self._brute_force(attacker, target):
                        yield p, "brute-force"
                elif name == "icmp-flood":
                    for p in self._icmp_flood(attacker, target):
                        yield p, "icmp-flood"
                elif name == "distributed-scan":
                    for p in self._distributed_scan(_BOTNET_SUBNET, _LOCAL_HOSTS):
                        yield p, "distributed-scan"
            # Occasionally inject benign attack-shaped noise (labeled benign).
            if noise and emitted > 0 and emitted % 40 == 0:
                for p in self._benign_noise():
                    yield p, None
            yield self._benign(), None
            emitted += 1
