# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.1] - 2026-08-23

### Fixed

- Live capture now uses a bounded packet buffer instead of an unbounded one, so
  a traffic spike or flood can no longer accumulate packets faster than they are
  analysed until memory is exhausted. When the buffer saturates, the newest
  packets are dropped and the count is logged, so the tool degrades gracefully
  under load and stays alive at the moment it is most needed, rather than
  crashing. The buffer size is configurable via `LiveCapture(max_queue=...)`.

## [1.3.0] - 2026-08-23

### Added

- A `service` command that runs Sumud continuously as a background service:
  live detection and the dashboard together, with automatic restart on failure
  (exponential backoff, bounded so a fatal fault still surfaces) and scheduled
  pruning of alerts past a retention window, so the database stays bounded over
  months of operation.
- Deployment support for running 24/7 on all major platforms, under `deploy/`:
  a systemd unit and installer for Linux (runs as an unprivileged user with just
  the packet-capture capability), a launchd daemon and installer for macOS, and
  a Scheduled Task installer for Windows. Each survives reboots and restarts on
  failure.
- The dashboard now backfills alerts from the API on connect and reconnect, so a
  detection is never missed in the view even if it was raised before the browser
  connected or the WebSocket briefly dropped.

### Changed

- `LiveCapture` now accepts no interface (uses the capture backend's default)
  in addition to an explicit one.

## [1.2.0] - 2026-08-23

### Added

- A self-measuring accuracy benchmark: the simulator emits labeled traffic and
  the benchmark reports precision, recall, and F1 per rule plus an overall
  false-positive rate, averaged over many seeded runs. Benign attack-shaped
  noise is mixed in so the false-positive measurement is meaningful. Available
  as `sumud benchmark`.
- Adaptive thresholds for the port-scan detector: an online mean/variance
  baseline (Welford's algorithm) flags statistical outliers with the fixed
  threshold as a floor. Measured to cut the false-positive rate from 5.0% to
  1.9% while keeping recall at 100%. Enable with `sumud benchmark --adaptive`.
- Alert history export to CSV and JSON, from the CLI (`sumud export`), the
  dashboard export buttons, or the API (`/api/export/csv`, `/api/export/json`).
- Dashboard screenshots and a benchmarking section in the README.

## [1.1.0] - 2026-08-23

### Added

- Two new detectors: ICMP flood (ping floods, ICMPv4 and ICMPv6) and
  distributed scan (coordinated reconnaissance aggregated by source /24 subnet,
  catching botnets that stay under per-source thresholds).
- IPv6 support in the live capture backend, alongside IPv4.
- Alert enrichment: every alert now carries the target address, protocol, and a
  bounded sample of the packets that triggered it, as evidence.
- A knowledge base giving each detection rule a reviewed explanation (what the
  attack is, how it works, how Sumud detects it) plus ordered mitigations and
  MITRE ATT&CK references.
- SQLite-backed alert history with searchable, filterable storage and aggregate
  statistics. Uses only the standard library.
- A JSON API on the dashboard server: recent alerts with filters, full
  per-alert detail (evidence and knowledge), aggregate stats, and per-rule
  knowledge.
- Dashboard alert detail drawer: click any alert to see source and target,
  a technical explanation, recommended actions, and the evidence packets.
- Dashboard distribution charts: alerts by rule, by severity, and top sources.
- Severity-differentiated alert sounds in the dashboard, generated with the Web
  Audio API (no external assets).

## [1.0.0] - 2026-08-23

First release.

### Added

- Detection engine with three rule-based detectors: port scan, SYN flood, and
  brute force, each driven by rolling time windows.
- Simulation backend that generates benign traffic with injectable attacks, so
  the tool is demonstrable without privileges or a real attacker.
- Live capture backend built on scapy, normalizing real packets into the same
  model the simulator produces. scapy is an optional dependency, imported
  lazily, with friendly errors when it is missing or privileges are lacking.
- Command-line interface with `monitor`, `interfaces`, and `dashboard`
  subcommands, colored alert panels, JSON logging, and configurable thresholds.
- Real-time web dashboard streaming alerts over WebSocket, with a live packet
  pulse, per-rule counters, packets-per-second, a timeline, and an alert feed.
  Display fonts are embedded locally.

[1.3.1]: https://github.com/c-roubi/sumud/releases/tag/v1.3.1
[1.3.0]: https://github.com/c-roubi/sumud/releases/tag/v1.3.0
[1.2.0]: https://github.com/c-roubi/sumud/releases/tag/v1.2.0
[1.1.0]: https://github.com/c-roubi/sumud/releases/tag/v1.1.0
[1.0.0]: https://github.com/c-roubi/sumud/releases/tag/v1.0.0
