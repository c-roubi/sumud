# Sumud

[![CI](https://github.com/c-roubi/sumud/actions/workflows/ci.yml/badge.svg)](https://github.com/c-roubi/sumud/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Sumud (Arabic: صمود, "steadfastness") is a lightweight network intrusion
detection system. It watches network traffic, applies a small set of rule-based
detectors, and raises alerts on suspicious patterns such as port scans, SYN
floods, and brute-force attempts against authentication services.

It runs in two modes. **Simulation** generates benign traffic with injectable
attacks, so the tool can be demonstrated anywhere without privileges or a real
attacker. **Live** capture reads real packets from an interface. Both modes feed
the same detection engine, and both can drive either the command line or the
real-time web dashboard.

Sumud is a learning-grade detector built to be read, run, and understood. It is
not a replacement for a production IDS such as Suricata or Zeek; it does not do
deep packet inspection, signature databases, or stateful flow reassembly. Its
value is a clean, well-tested implementation of a few classic heuristics and the
plumbing around them.

## Dashboard

The real-time web dashboard shows a live packet pulse, per-rule detection
counters, a timeline, a streaming alert feed, and a distribution breakdown.

![Sumud dashboard](docs/images/dashboard.png)

Clicking any alert opens a detail panel with the source and target, a technical
explanation of the attack, how Sumud detected it, recommended mitigations, and
the packets that triggered the alert.

![Alert detail](docs/images/alert-detail.png)

## Features

- Five rule-based detectors, each using rolling time windows:
  - **port scan**: one source touching many distinct destination ports
  - **SYN flood**: a high rate of SYN packets from one source
  - **brute force**: repeated connection attempts to auth ports (SSH, RDP, and
    similar)
  - **ICMP flood**: a high rate of ICMP packets from one source (ICMPv4/v6)
  - **distributed scan**: a coordinated scan aggregated by source /24 subnet,
    which catches botnets that keep each individual host under the per-source
    threshold
- IPv4 and IPv6 traffic, live or simulated, through one source-agnostic engine.
- Enriched alerts: each carries the target, protocol, and a sample of the
  packets that triggered it, as evidence.
- A knowledge base: every rule has a reviewed explanation of the attack, how
  Sumud detects it, ordered mitigations, and MITRE ATT&CK references.
- SQLite-backed alert history, searchable and filterable, with aggregate stats,
  and CSV/JSON export from the CLI, the dashboard, or the API.
- A self-measuring accuracy benchmark (precision, recall, F1, false-positive
  rate) with optional adaptive thresholds that cut false positives.
- A colored command-line interface with per-alert panels, JSON logging, and
  configurable thresholds.
- A real-time web dashboard: a live packet pulse, per-rule counters, packets per
  second, a timeline, a streaming alert feed, distribution charts, and a
  click-through detail drawer with evidence and recommended actions. Severity is
  also signalled by sound.
- Full type hints (`mypy --strict`), linting (`ruff`), and a test suite, all run
  in CI on Python 3.10, 3.11, and 3.12.

## Install

Sumud targets Python 3.10 and newer.

```bash
git clone https://github.com/c-roubi/sumud.git
cd sumud
pip install -e .
```

The base install runs simulation mode and the command line with no third-party
dependencies. Two optional extras add the remaining capabilities:

```bash
pip install -e ".[live]"   # scapy, for live packet capture
pip install -e ".[web]"    # websockets, for the dashboard
pip install -e ".[dev]"    # pytest, ruff, mypy
```

## Usage

### Monitor simulated traffic

```bash
sumud monitor --simulate --seed 42
```

This is the default mode and needs no privileges. Attacks are injected into an
otherwise benign stream, so you will see all three detectors fire.

### Monitor live traffic

Live capture requires elevated privileges and the `live` extra. List the
available interfaces first, the way a packet analyzer does:

```bash
sumud interfaces
```

Then capture on the interface you choose:

```bash
sudo sumud monitor --live --interface eth0
```

You always pick the capture point explicitly; there is no default interface.

### Log alerts to a file

```bash
sumud monitor --simulate --json alerts.jsonl
```

Each alert is appended as a JSON object, one per line.

### Tune thresholds

Every detector's window and threshold is configurable, for example:

```bash
sumud monitor --simulate --scan-ports 25 --flood-threshold 200
```

Run `sumud monitor --help` for the full list.

### Web dashboard

```bash
pip install -e ".[web]"
sumud dashboard
```

Then open <http://127.0.0.1:8000/>. By default the dashboard is driven by the
simulator, so it always has something to show. Click any alert in the feed to
open a detail drawer with the source and target, a technical explanation of the
attack, recommended actions, and the packets that triggered it. To drive the
dashboard from live traffic:

```bash
sudo sumud dashboard --live --interface eth0
```

Alerts are persisted to a SQLite database (`sumud.db` by default; override with
`--db`, or use `--db :memory:` for an ephemeral run). The server exposes a small
read-only JSON API over the same port:

- `GET /api/alerts`: recent alerts, with optional `rule`, `severity`, `src_ip`,
  `limit`, and `offset` query parameters
- `GET /api/alerts/{id}`: one alert with its full evidence and knowledge
- `GET /api/stats`: aggregate counts (by rule, by severity, top sources)
- `GET /api/knowledge/{rule}`: the explanatory material for a rule

## How it works

A packet source produces normalized `Packet` objects. The simulator generates
them; the live backend reads them from scapy and maps each one into the same
shape. The engine feeds every packet to every detector and collects any alerts.

Each detector keeps per-source state in a rolling time window and fires when a
count crosses its threshold:

- **Port scan** counts distinct destination ports per source over a window,
  looking only at connection attempts (SYN without ACK).
- **SYN flood** counts SYN packets per source over a short window.
- **Brute force** counts connection attempts per source to a set of known
  authentication ports.
- **ICMP flood** counts ICMP packets per source over a short window.
- **Distributed scan** aggregates SYN attempts by the source /24 subnet and
  counts the distinct (target host, port) combinations the subnet touches, so a
  coordinated scan is caught even when each individual host stays quiet.

When a detector fires, it attaches a sample of the packets it saw as evidence,
and the alert is enriched with the target and protocol. Alerts are persisted to
SQLite for history and statistics.

## Accuracy and benchmarking

A detector is only as good as its accuracy, so Sumud measures its own. The
simulator can emit labeled traffic, tagging every packet with the attack it
belongs to (or as benign), and the benchmark runs the engine over many seeded
streams, comparing the alerts raised against ground truth. It reports precision,
recall, and F1 per rule, plus an overall false-positive rate. To make the
false-positive number meaningful rather than trivial, the benchmark mixes in
benign but attack-shaped traffic (partial scans, a few failed logins, short ping
bursts) that a good detector must not alert on.

```bash
sumud benchmark --runs 20
```

With fixed thresholds, recall is perfect but the port-scan rule produces some
false positives on benign partial scans:

```
  rule                precision   recall      f1
  --------------------------------------------
  port-scan                0.74     1.00    0.85
  brute-force              0.95     1.00    0.98
  syn-flood                1.00     1.00    1.00
  icmp-flood               1.00     1.00    1.00
  distributed-scan         1.00     1.00    1.00

  macro F1             : 0.965
  false-positive rate  : 0.050
```

Sumud also supports **adaptive thresholds**: instead of a fixed cutoff, the
port-scan detector learns the normal distinct-port count online (a running mean
and variance) and alerts on statistical outliers, with the fixed threshold as a
floor. This measurably cuts false positives without missing any attacks:

```bash
sumud benchmark --runs 20 --adaptive
```

```
  rule                precision   recall      f1
  --------------------------------------------
  port-scan                0.91     1.00    0.95
  ...
  macro F1             : 0.986
  false-positive rate  : 0.019
```

The false-positive rate drops from 5.0% to 1.9% while recall stays at 100%.

## Exporting history

Stored alerts can be exported for reporting or further analysis, from the CLI:

```bash
sumud export --format csv --output alerts.csv
sumud export --format json --output alerts.json
```

or from the dashboard, using the export buttons, or directly from the API at
`/api/export/csv` and `/api/export/json`.

## Running 24/7 as a service

Sumud can run as an always-on background service that captures live traffic,
detects intrusions, and serves the dashboard continuously:

```bash
sumud service --interface eth0
```

The service runs live detection and the dashboard together, restarts its worker
automatically on failure (with bounded exponential backoff), and prunes alerts
older than a retention window so the database stays bounded over months of
operation. To try it with no privileges or real traffic, use `--simulate`.

For a true install that also survives reboots, the `deploy/` directory has
native service definitions and one-command installers for each platform: a
systemd unit for Linux (running as an unprivileged user with only the
packet-capture capability), a launchd daemon for macOS, and a Scheduled Task for
Windows. See [`deploy/README.md`](deploy/README.md) for the full guide.

```bash
# Linux
cd deploy/linux && sudo ./install.sh eth0

# macOS
cd deploy/macos && sudo ./install.sh en0

# Windows (elevated PowerShell; needs Npcap)
cd deploy\windows; .\install.ps1 -Interface "Ethernet"
```

## Exit codes

The command line uses conventional exit codes:

- `0`: clean exit (the stream finished, or you interrupted with Ctrl-C)
- `1`: a capture or runtime error, printed without a traceback
- `2`: invalid command-line usage

## Development

```bash
pip install -e ".[dev,web]"
ruff check src tests
mypy --strict src tests
pytest
```

CI runs the same three checks on Python 3.10, 3.11, and 3.12.

## Responsible use

Sumud is for monitoring networks you own or are authorized to inspect. Live
capture observes real traffic; use it lawfully and with permission.

## License

Released under the MIT License. See [LICENSE](LICENSE).

The dashboard embeds the Orbitron and JetBrains Mono fonts, both under the SIL
Open Font License; their license files are included alongside the font files.
