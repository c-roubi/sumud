"""Command-line interface.

Exposes three subcommands:

* ``sumud monitor``     run the detection engine over live or simulated traffic
* ``sumud interfaces``  list capture interfaces (like a packet analyzer does)
* ``sumud dashboard``   serve the real-time web dashboard

The CLI is intentionally thin: it parses arguments, wires up the engine with the
chosen source and thresholds, and renders alerts. All detection logic lives in
the engine and detectors.

Exit codes
----------
0  clean exit (stream finished, or interrupted by the user with Ctrl-C)
1  a capture or runtime error the user should see (printed without a traceback)
2  invalid command-line usage (argparse default)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator, Sequence
from typing import TextIO

from sumud._version import __version__
from sumud.detection import BruteForceDetector, PortScanDetector, SynFloodDetector
from sumud.detection.base import Detector
from sumud.engine import Engine
from sumud.models import Alert, Packet
from sumud.output import (
    Palette,
    format_alert,
    format_alert_line,
    should_use_color,
)
from sumud.simulate import Simulator

_ETHICAL_NOTICE = (
    "Sumud is for monitoring networks you own or are authorized to inspect. "
    "Live capture observes real traffic; use it responsibly and lawfully."
)

# Exit codes, referenced in the module docstring.
_EXIT_OK = 0
_EXIT_ERROR = 1


def build_detectors(args: argparse.Namespace) -> list[Detector]:
    """Construct the detector set from parsed CLI thresholds."""
    from sumud.detection.distributed_scan import DistributedScanDetector
    from sumud.detection.icmp_flood import IcmpFloodDetector

    return [
        PortScanDetector(
            window_seconds=args.scan_window,
            distinct_ports=args.scan_ports,
        ),
        SynFloodDetector(
            window_seconds=args.flood_window,
            syn_threshold=args.flood_threshold,
        ),
        BruteForceDetector(
            window_seconds=args.brute_window,
            attempt_threshold=args.brute_threshold,
        ),
        IcmpFloodDetector(
            window_seconds=args.icmp_window,
            packet_threshold=args.icmp_threshold,
        ),
        DistributedScanDetector(
            window_seconds=args.dscan_window,
            distinct_pairs=args.dscan_pairs,
        ),
    ]


def _packet_source(args: argparse.Namespace) -> Iterator[Packet]:
    """Return the packet iterator for the chosen mode.

    Importing capture lazily keeps scapy optional: simulation mode never touches
    it, so the tool runs with no extra dependencies unless ``--live`` is used.
    """
    if args.live:
        from sumud.capture import LiveCapture

        capture = LiveCapture(
            interface=args.interface,
            bpf_filter=args.filter,
            count=args.packets if args.packets else 0,
        )
        return capture.stream()

    sim = Simulator(seed=args.seed)
    return sim.stream(packets=args.packets or 500)


class _AlertSink:
    """Renders alerts to the console and, optionally, to a JSON-lines file."""

    def __init__(
        self,
        palette: Palette,
        quiet: bool,
        json_file: TextIO | None,
        out: TextIO,
    ) -> None:
        self._palette = palette
        self._quiet = quiet
        self._json_file = json_file
        self._out = out

    def __call__(self, alert: Alert) -> None:
        if self._quiet:
            print(format_alert_line(alert, self._palette), file=self._out)
        else:
            print(format_alert(alert, self._palette), file=self._out)
            print(file=self._out)
        if self._json_file is not None:
            self._json_file.write(json.dumps(alert.to_dict()) + "\n")
            self._json_file.flush()


def _run_monitor(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    palette = Palette(enabled=should_use_color(args.no_color))
    mode = "live" if args.live else "simulation"

    print(palette.dim(_ETHICAL_NOTICE), file=err)
    print(palette.paint(f"sumud {__version__}", "#2bed33", bold=True), file=err)
    print(palette.dim(f"mode: {mode}"), file=err)
    if args.live:
        print(palette.dim(f"interface: {args.interface}"), file=err)
    print(file=err)

    engine = Engine(detectors=build_detectors(args))

    json_file: TextIO | None = None
    if args.json:
        try:
            json_file = open(args.json, "w", encoding="utf-8")  # noqa: SIM115
        except OSError as exc:
            print(f"error: cannot open JSON log '{args.json}': {exc}", file=err)
            return _EXIT_ERROR

    sink = _AlertSink(palette, args.quiet, json_file, out)

    try:
        source = _packet_source(args)
    except Exception as exc:  # noqa: BLE001 - capture errors carry user messages
        _print_error(exc, err)
        if json_file is not None:
            json_file.close()
        return _EXIT_ERROR

    try:
        engine.run(source, on_alert=sink)
    except KeyboardInterrupt:
        print(file=err)
        print(palette.dim("interrupted"), file=err)
    except Exception as exc:  # noqa: BLE001 - present friendly capture errors
        _print_error(exc, err)
        return _EXIT_ERROR
    finally:
        if json_file is not None:
            json_file.close()

    _print_summary(engine, palette, err)
    return _EXIT_OK


def _print_error(exc: Exception, err: TextIO) -> None:
    """Print a friendly error. Capture errors carry user-facing messages."""
    from sumud.capture import CaptureError

    if isinstance(exc, CaptureError):
        print(str(exc), file=err)
    else:
        print(f"error: {exc}", file=err)


def _print_summary(engine: Engine, palette: Palette, err: TextIO) -> None:
    stats = engine.stats
    print(file=err)
    print(palette.paint("session summary", "#2bed33", bold=True), file=err)
    print(palette.dim(f"  packets inspected : {stats.packets}"), file=err)
    print(palette.dim(f"  alerts raised     : {stats.alerts}"), file=err)
    for rule, count in sorted(stats.by_rule.items()):
        print(palette.dim(f"    {rule:<14}: {count}"), file=err)


def _run_interfaces(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    try:
        from sumud.capture import list_interfaces
    except ImportError:  # pragma: no cover - defensive
        print("error: capture support is unavailable", file=err)
        return _EXIT_ERROR

    try:
        interfaces = list_interfaces()
    except Exception as exc:  # noqa: BLE001 - friendly message for missing scapy
        _print_error(exc, err)
        return _EXIT_ERROR

    if not interfaces:
        print("no capture interfaces found", file=out)
        return _EXIT_OK

    palette = Palette(enabled=should_use_color(args.no_color))
    print(palette.paint("available interfaces", "#2bed33", bold=True), file=out)
    for name in interfaces:
        print(f"  {name}", file=out)
    return _EXIT_OK


def _run_service(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from sumud.service import ServiceConfig, run_service

    config = ServiceConfig(
        host=args.host,
        port=args.port,
        interface=args.interface,
        bpf_filter=args.filter,
        simulate=args.simulate,
        db_path=args.db,
        retention_days=args.retention_days,
        port_scan_threshold=args.port_scan_threshold,
        syn_flood_threshold=args.syn_flood_threshold,
        brute_force_threshold=args.brute_force_threshold,
    )
    return run_service(config)


def _run_export(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from sumud.storage import AlertStore

    store = AlertStore(args.db)
    try:
        content = (store.export_csv() if args.format == "csv"
                   else store.export_json())
    finally:
        store.close()

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(content)
        except OSError as exc:
            print(f"error: cannot write '{args.output}': {exc}", file=err)
            return _EXIT_ERROR
        print(f"exported to {args.output}", file=err)
    else:
        print(content, file=out)
    return _EXIT_OK


def _run_benchmark(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    from sumud.benchmark import adaptive_detectors, default_detectors, run_benchmark

    palette = Palette(enabled=should_use_color(args.no_color))
    factory = adaptive_detectors if args.adaptive else default_detectors
    result = run_benchmark(
        runs=args.runs,
        packets=args.packets,
        noise=not args.no_noise,
        factory=factory,
    )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2), file=out)
        return _EXIT_OK

    data = result.to_dict()
    print(palette.paint("detection accuracy benchmark", "#2bed33", bold=True),
          file=out)
    print(palette.dim(f"  {args.runs} runs, {args.packets} packets each, "
                      f"noise {'off' if args.no_noise else 'on'}, "
                      f"thresholds {'adaptive' if args.adaptive else 'fixed'}"),
          file=out)
    print(file=out)

    header = f"  {'rule':<18}{'precision':>11}{'recall':>9}{'f1':>8}"
    print(palette.paint(header, "#8a8f98"), file=out)
    print(palette.dim("  " + "-" * 44), file=out)
    per_rule = data["per_rule"]
    assert isinstance(per_rule, dict)
    for rule, s in per_rule.items():
        line = (f"  {rule:<18}{s['precision']:>11.2f}"
                f"{s['recall']:>9.2f}{s['f1']:>8.2f}")
        print(line, file=out)

    print(file=out)
    print(palette.paint("  overall", "#2bed33", bold=True), file=out)
    print(f"  macro precision      : {data['macro_precision']:.3f}", file=out)
    print(f"  macro recall         : {data['macro_recall']:.3f}", file=out)
    print(f"  macro F1             : {data['macro_f1']:.3f}", file=out)
    print(f"  false-positive rate  : {data['false_positive_rate']:.3f}", file=out)
    return _EXIT_OK


def _run_dashboard(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    palette = Palette(enabled=should_use_color(args.no_color))
    print(palette.dim(_ETHICAL_NOTICE), file=err)
    try:
        from sumud.web import serve
    except ImportError:
        print(
            "The dashboard needs the 'websockets' package.\n"
            "Install it with:  pip install 'sumud[web]'",
            file=err,
        )
        return _EXIT_ERROR

    # Optionally drive the dashboard from live capture instead of simulation.
    source = None
    delay = 0.02
    if args.live:
        try:
            from sumud.capture import LiveCapture

            source = LiveCapture(
                interface=args.interface,
                bpf_filter=args.filter,
            ).stream()
            delay = 0.0
        except Exception as exc:  # noqa: BLE001 - friendly capture message
            _print_error(exc, err)
            return _EXIT_ERROR

    try:
        serve(
            host=args.host,
            port=args.port,
            seed=args.seed,
            source=source,
            delay=delay,
            db_path=args.db,
        )
    except KeyboardInterrupt:
        print(file=err)
        print(palette.dim("dashboard stopped"), file=err)
    except Exception as exc:  # noqa: BLE001
        _print_error(exc, err)
        return _EXIT_ERROR
    return _EXIT_OK


def _add_threshold_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("detection thresholds")
    group.add_argument("--scan-window", type=float, default=5.0,
                       help="port-scan window in seconds (default: 5.0)")
    group.add_argument("--scan-ports", type=int, default=15,
                       help="distinct ports that trigger a scan alert (default: 15)")
    group.add_argument("--flood-window", type=float, default=2.0,
                       help="SYN-flood window in seconds (default: 2.0)")
    group.add_argument("--flood-threshold", type=int, default=100,
                       help="SYNs per window that trigger a flood alert (default: 100)")
    group.add_argument("--brute-window", type=float, default=10.0,
                       help="brute-force window in seconds (default: 10.0)")
    group.add_argument("--brute-threshold", type=int, default=20,
                       help="attempts per window that trigger a brute-force alert "
                            "(default: 20)")
    group.add_argument("--icmp-window", type=float, default=3.0,
                       help="ICMP flood window in seconds (default: 3.0)")
    group.add_argument("--icmp-threshold", type=int, default=100,
                       help="ICMP packets per window that trigger a flood alert "
                            "(default: 100)")
    group.add_argument("--dscan-window", type=float, default=30.0,
                       help="distributed-scan window in seconds (default: 30.0)")
    group.add_argument("--dscan-pairs", type=int, default=80,
                       help="distinct (host, port) pairs from one /24 that trigger "
                            "a distributed-scan alert (default: 80)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sumud",
        description="Sumud - a lightweight network intrusion detection system.",
    )
    parser.add_argument("--version", action="version",
                        version=f"sumud {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # monitor
    monitor = sub.add_parser(
        "monitor",
        help="run detection over live or simulated traffic",
        description="Monitor traffic and raise alerts on suspicious patterns.",
    )
    source = monitor.add_mutually_exclusive_group()
    source.add_argument("--simulate", action="store_true",
                        help="generate benign traffic with injected attacks "
                             "(default)")
    source.add_argument("--live", action="store_true",
                        help="capture real packets (requires privileges and scapy)")
    monitor.add_argument("--interface", "-i", default=None,
                         help="interface for live capture (see: sumud interfaces)")
    monitor.add_argument("--filter", default=None,
                         help="optional BPF filter for live capture, e.g. 'tcp'")
    monitor.add_argument("--packets", type=int, default=0,
                         help="number of packets to process, then stop "
                              "(simulation default: 500; live default: unbounded)")
    monitor.add_argument("--seed", type=int, default=None,
                         help="seed for reproducible simulation")
    monitor.add_argument("--json", metavar="FILE", default=None,
                         help="append each alert as JSON to FILE")
    monitor.add_argument("--no-color", action="store_true",
                         help="disable colored output")
    monitor.add_argument("--quiet", "-q", action="store_true",
                         help="one line per alert instead of a panel")
    _add_threshold_args(monitor)

    # interfaces
    interfaces = sub.add_parser(
        "interfaces",
        help="list available capture interfaces",
        description="List the network interfaces available for live capture.",
    )
    interfaces.add_argument("--no-color", action="store_true",
                            help="disable colored output")

    # dashboard
    dashboard = sub.add_parser(
        "dashboard",
        help="serve the real-time web dashboard",
        description="Serve the live web dashboard, driven by the simulator.",
    )
    dashboard.add_argument("--host", default="127.0.0.1",
                           help="host to bind (default: 127.0.0.1)")
    dashboard.add_argument("--port", type=int, default=8000,
                           help="port to bind (default: 8000)")
    dashboard.add_argument("--seed", type=int, default=None,
                           help="seed for reproducible simulation")
    dashboard.add_argument("--live", action="store_true",
                           help="drive the dashboard from live capture "
                                "(requires privileges and scapy)")
    dashboard.add_argument("--interface", "-i", default=None,
                           help="interface for live capture (see: sumud interfaces)")
    dashboard.add_argument("--filter", default=None,
                           help="optional BPF filter for live capture, e.g. 'tcp'")
    dashboard.add_argument("--db", default="sumud.db",
                           help="SQLite file for alert history "
                                "(default: sumud.db; use ':memory:' for ephemeral)")
    dashboard.add_argument("--no-color", action="store_true",
                           help="disable colored output")

    # benchmark
    benchmark = sub.add_parser(
        "benchmark",
        help="measure detection accuracy against known ground truth",
        description="Run the detectors over labeled traffic and report "
                    "precision, recall, F1, and the false-positive rate.",
    )
    benchmark.add_argument("--runs", type=int, default=20,
                           help="number of seeded streams to average (default: 20)")
    benchmark.add_argument("--packets", type=int, default=700,
                           help="benign packet budget per stream (default: 700)")
    benchmark.add_argument("--no-noise", action="store_true",
                           help="disable benign attack-shaped noise injection")
    benchmark.add_argument("--adaptive", action="store_true",
                           help="use adaptive thresholds for the port-scan detector")
    benchmark.add_argument("--json", action="store_true",
                           help="emit results as JSON instead of a table")
    benchmark.add_argument("--no-color", action="store_true",
                           help="disable colored output")

    # export
    export = sub.add_parser(
        "export",
        help="export stored alert history to JSON or CSV",
        description="Export the alert history database to a file.",
    )
    export.add_argument("--db", default="sumud.db",
                        help="SQLite file to read (default: sumud.db)")
    export.add_argument("--format", choices=("json", "csv"), default="json",
                        help="output format (default: json)")
    export.add_argument("--output", "-o", default=None,
                        help="output file (default: stdout)")

    # service
    service = sub.add_parser(
        "service",
        help="run continuously as a background service (24/7)",
        description="Run live detection and the dashboard as a long-running, "
                    "self-restarting service, suitable for systemd, launchd, "
                    "or a Windows service.",
    )
    service.add_argument("--host", default="127.0.0.1",
                         help="dashboard bind address (default: 127.0.0.1; "
                              "use 0.0.0.0 to expose on the network)")
    service.add_argument("--port", type=int, default=8000,
                         help="dashboard port (default: 8000)")
    service.add_argument("--interface", "-i", default=None,
                         help="interface to capture on (default: scapy's default)")
    service.add_argument("--filter", default=None,
                         help="optional BPF filter, e.g. 'tcp or icmp'")
    service.add_argument("--simulate", action="store_true",
                         help="run on simulated traffic instead of live capture "
                              "(no privileges needed; useful for testing the "
                              "service setup)")
    service.add_argument("--db", default="sumud.db",
                         help="SQLite file for alert history (default: sumud.db)")
    service.add_argument("--retention-days", type=int, default=30,
                         help="prune alerts older than this many days "
                              "(default: 30; 0 disables pruning)")
    service.add_argument("--port-scan-threshold", type=int, default=15,
                         help="distinct ports to flag a scan (default: 15)")
    service.add_argument("--syn-flood-threshold", type=int, default=100,
                         help="SYNs per window to flag a flood (default: 100)")
    service.add_argument("--brute-force-threshold", type=int, default=5,
                         help="attempts to flag brute force (default: 5)")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    out = sys.stdout
    err = sys.stderr

    if args.command == "monitor":
        if args.live and not args.interface:
            parser.error(
                "--live requires --interface; list interfaces with: "
                "sumud interfaces"
            )
        return _run_monitor(args, out, err)
    if args.command == "interfaces":
        return _run_interfaces(args, out, err)
    if args.command == "dashboard":
        if args.live and not args.interface:
            parser.error(
                "--live requires --interface; list interfaces with: "
                "sumud interfaces"
            )
        return _run_dashboard(args, out, err)
    if args.command == "benchmark":
        return _run_benchmark(args, out, err)
    if args.command == "export":
        return _run_export(args, out, err)
    if args.command == "service":
        return _run_service(args, out, err)

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return _EXIT_ERROR  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
