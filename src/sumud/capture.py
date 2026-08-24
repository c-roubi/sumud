"""Live capture backend.

Sniffs real packets off a network interface with ``scapy`` and normalizes each
one into the same :class:`Packet` the simulator produces, so the detection
engine consumes live and simulated traffic identically.

``scapy`` is an optional dependency (installed via the ``live`` extra). It is
imported lazily so the rest of the tool (CLI, simulation, dashboard) works
without it. When it is missing, or when the process lacks the privileges needed
to open a raw socket, capture fails with a clear, actionable message rather than
a raw traceback.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from queue import Empty, Full, Queue
from time import monotonic
from typing import Any

from sumud.models import Packet


class CaptureError(RuntimeError):
    """Raised when live capture cannot start or run.

    Carries a human-readable message suitable for showing directly to the user;
    the CLI prints it without a traceback.
    """


# The TCP flag letters the detectors care about. scapy renders a packet's
# flags as a string of these letters (for example "SA" for SYN+ACK), so
# normalization is a straight character filter.
_KNOWN_FLAGS = frozenset("SAFRPU")


def _require_scapy() -> Any:
    """Import scapy lazily, converting import failure into a friendly error."""
    try:
        from scapy import all as scapy_all
    except ImportError as exc:  # pragma: no cover - exercised via message test
        raise CaptureError(
            "Live capture needs the 'scapy' package, which is not installed.\n"
            "Install it with:  pip install 'sumud[live]'\n"
            "Or run in simulation mode instead:  sumud monitor --simulate"
        ) from exc
    return scapy_all


def list_interfaces() -> list[str]:
    """Return the names of available capture interfaces.

    Used by the ``sumud interfaces`` command so the user can pick one, the way
    a packet analyzer lists interfaces on startup.
    """
    scapy_all = _require_scapy()
    interfaces: list[str] = list(scapy_all.get_if_list())
    return interfaces


def _normalize_flags(raw: object) -> frozenset[str]:
    """Convert scapy's TCP flag representation into our flag-letter set."""
    return frozenset(ch for ch in str(raw) if ch in _KNOWN_FLAGS)


def _to_packet(scapy_all: Any, raw: Any) -> Packet | None:
    """Normalize one scapy packet into a :class:`Packet`.

    Handles both IPv4 and IPv6. Returns ``None`` for packets with no network
    layer (for example ARP or raw Ethernet), which the detectors have no use for.
    """
    ip4 = scapy_all.IP
    ip6 = scapy_all.IPv6
    tcp_layer = scapy_all.TCP
    udp_layer = scapy_all.UDP
    icmp4 = scapy_all.ICMP

    has_ip4 = raw.haslayer(ip4)
    has_ip6 = raw.haslayer(ip6)
    if not (has_ip4 or has_ip6):
        return None

    # Prefer the innermost network layer; IPv6 over IPv4 for tunnelled packets.
    net = raw[ip6] if has_ip6 else raw[ip4]
    src_ip = str(net.src)
    dst_ip = str(net.dst)
    ts = float(getattr(raw, "time", 0.0))
    # IPv4 carries total length in "len"; IPv6 payload length in "plen".
    length = (int(getattr(net, "len", 0) or 0) if has_ip4
              else int(getattr(net, "plen", 0) or 0) + 40)  # + fixed IPv6 header

    if raw.haslayer(tcp_layer):
        tcp = raw[tcp_layer]
        return Packet(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="tcp",
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            flags=_normalize_flags(tcp.flags),
            length=length,
        )

    if raw.haslayer(udp_layer):
        udp = raw[udp_layer]
        return Packet(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="udp",
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            flags=frozenset(),
            length=length,
        )

    # Both ICMPv4 and ICMPv6 normalize to protocol="icmp"; detectors treat them
    # the same because the flood heuristic does not depend on the ICMP type.
    if raw.haslayer(icmp4) or raw.haslayer(scapy_all.ICMPv6EchoRequest):
        return Packet(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="icmp",
            flags=frozenset(),
            length=length,
        )

    # Other IPv6 extension headers, ESP, AH, etc. are not modelled.
    return None


class LiveCapture:
    """Sniffs packets off an interface and yields normalized :class:`Packet`.

    The stream is unbounded by default and runs until the caller stops iterating
    (the CLI stops it on Ctrl-C). Pass ``count`` to capture a fixed number of
    IP packets and then stop, which the tests use.

    Parameters
    ----------
    interface : str
        Name of the interface to capture on, for example ``"eth0"``. Required;
        there is no default, so the user always chooses their capture point.
    bpf_filter : str | None
        Optional Berkeley Packet Filter expression to limit what is captured,
        for example ``"tcp"``.
    count : int
        Number of IP packets to yield before stopping. ``0`` means run until
        interrupted.
    timeout : float | None
        Stop after this many seconds even if ``count`` has not been reached.
        ``None`` means run until interrupted (or until ``count`` is met).
    """

    def __init__(
        self,
        interface: str | None = None,
        bpf_filter: str | None = None,
        count: int = 0,
        timeout: float | None = None,
        max_queue: int = 10_000,
    ) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.count = count
        self.timeout = timeout
        # Upper bound on packets buffered between the sniffer thread and the
        # consumer. Sized to absorb a burst without letting a sustained flood
        # exhaust memory; packets beyond this are dropped and counted.
        self.max_queue = max_queue

    def stream(self) -> Iterator[Packet]:
        """Yield normalized packets from the interface until stopped.

        Raises
        ------
        CaptureError
            If scapy is missing, the interface is invalid, or the process lacks
            the privileges required to open a raw socket.
        """
        scapy_all = _require_scapy()

        # scapy's sniff() is callback-driven; AsyncSniffer runs it on its own
        # thread and hands each packet to a callback. We push normalized packets
        # onto a thread-safe queue and pull them off here, so the public API is
        # a clean generator that blocks efficiently instead of busy-waiting.
        # Errors are converted into CaptureError so the CLI never surfaces a raw
        # traceback.
        try:
            yield from self._stream_via_sniff(scapy_all)
        except CaptureError:
            raise
        except PermissionError as exc:
            raise self._permission_error() from exc
        except OSError as exc:
            message = str(exc).lower()
            if "permission" in message or "operation not permitted" in message:
                raise self._permission_error() from exc
            raise CaptureError(
                f"Could not capture on interface '{self.interface}': {exc}\n"
                "Check that the interface name is correct "
                "(list them with:  sumud interfaces)."
            ) from exc

    def _stream_via_sniff(self, scapy_all: Any) -> Iterator[Packet]:
        # A bounded queue is what keeps the process safe under a traffic spike.
        # An unbounded queue would let packets pile up faster than they are
        # consumed until memory is exhausted and the process is killed - exactly
        # when, during a flood, the tool most needs to stay alive. With a bound,
        # the sniffer thread instead drops the newest packet when the buffer is
        # full and records how many were lost, so the tool degrades gracefully:
        # it keeps analysing what it can and reports the shortfall, rather than
        # crashing. This mirrors how production IDS engines shed load.
        packets: Queue[Packet] = Queue(maxsize=self.max_queue)
        dropped = [0]  # list so the closure can mutate it
        last_drop_log = [monotonic()]

        def handle(raw: Any) -> None:
            packet = _to_packet(scapy_all, raw)
            if packet is None:
                return
            try:
                packets.put_nowait(packet)
            except Full:
                # Buffer full: shed this packet rather than block the sniffer
                # thread (blocking it would drop packets at the kernel anyway
                # and stall capture). Count it so the load is visible.
                dropped[0] += 1

        sniffer = scapy_all.AsyncSniffer(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=handle,
            store=False,
        )
        sniffer.start()

        deadline = None if self.timeout is None else monotonic() + self.timeout
        yielded = 0
        try:
            while True:
                if deadline is not None and monotonic() >= deadline:
                    return
                # Periodically surface how many packets were shed, so sustained
                # overload is observable rather than silent.
                now = monotonic()
                if dropped[0] and now - last_drop_log[0] >= 5.0:
                    logging.getLogger("sumud.capture").warning(
                        "dropped %d packet(s) in the last %.0fs under load; "
                        "the capture buffer is saturated",
                        dropped[0],
                        now - last_drop_log[0],
                    )
                    dropped[0] = 0
                    last_drop_log[0] = now
                # Block for a packet, but wake up periodically so we can honor
                # the deadline and notice if the sniffer has stopped.
                wait = 0.2
                if deadline is not None:
                    wait = min(wait, max(0.0, deadline - monotonic()))
                try:
                    packet = packets.get(timeout=wait or 0.01)
                except Empty:
                    if not sniffer.running:
                        return
                    continue
                yield packet
                yielded += 1
                if self.count and yielded >= self.count:
                    return
        finally:
            if sniffer.running:
                sniffer.stop()

    def _permission_error(self) -> CaptureError:
        return CaptureError(
            "Live capture requires elevated privileges to open a raw socket.\n"
            "Re-run with sudo, for example:  sudo sumud monitor --live "
            f"--interface {self.interface}\n"
            "Or run without privileges in simulation mode:  "
            "sumud monitor --simulate"
        )


__all__ = ["CaptureError", "LiveCapture", "list_interfaces"]
