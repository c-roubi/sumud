# Running Sumud 24/7

Sumud can run as a always-on background service that captures live traffic,
detects intrusions, persists alerts, and serves the dashboard continuously. This
directory has everything needed to install it as a proper system service on
Linux, macOS, and Windows.

The service is one command:

```bash
sumud service --interface eth0
```

It runs live detection and the dashboard together, restarts itself if the worker
fails, and prunes alerts older than the retention window so the database stays
bounded over months of operation. The installers below wrap that command in each
platform's native service manager so it also survives reboots.

## What "the service" does

- Captures packets on the chosen interface and runs every detector on them.
- Persists alerts to a SQLite database (`--db`), so history survives restarts.
- Serves the dashboard and JSON API (`--host`, `--port`).
- Supervises itself: a worker failure is logged and retried with exponential
  backoff, up to a limit, so a transient fault self-heals but a fatal one still
  surfaces.
- Prunes alerts older than `--retention-days` (default 30) on a schedule, so the
  database does not grow without bound.

Logs go to standard output in a structured form; each platform's installer wires
that into the normal place (journald, log files, etc.).

## Prerequisites (all platforms)

- Python 3.10 or newer.
- Sumud installed with the live and web extras:
  ```bash
  pip install "sumud[live,web]"
  ```
- Privileges to capture packets (raw sockets). The installers handle this per
  platform (a Linux capability, root on macOS, SYSTEM on Windows).

Find your capture interface first:

```bash
sumud interfaces
```

## Linux (systemd)

```bash
cd deploy/linux
sudo ./install.sh eth0        # replace eth0 with your interface
```

This creates an unprivileged `sumud` user, installs the service to
`/etc/systemd/system/sumud.service`, grants just the packet-capture capability
(no full root), enables it at boot, and starts it.

```bash
systemctl status sumud        # check it
journalctl -u sumud -f        # follow logs
sudo systemctl stop sumud     # stop
sudo systemctl disable sumud  # don't start at boot
```

The dashboard is at <http://127.0.0.1:8000/>. To expose it on the network, edit
the unit's `--host` to `0.0.0.0` and reload.

## macOS (launchd)

```bash
cd deploy/macos
sudo ./install.sh en0         # en0 is Wi-Fi; use your interface
```

This installs a launchd daemon to `/Library/LaunchDaemons/` that starts at boot
and is kept alive.

```bash
tail -f /usr/local/var/log/sumud.log                              # logs
sudo launchctl unload /Library/LaunchDaemons/com.sumud.service.plist  # stop
```

## Windows (Scheduled Task)

Windows needs **Npcap** for packet capture. Install it first from
<https://npcap.com>, with "WinPcap API-compatible mode" enabled.

Then, in an **elevated** PowerShell (Run as Administrator):

```powershell
cd deploy\windows
.\install.ps1 -Interface "Ethernet"
```

This registers a Scheduled Task that runs as SYSTEM at startup with the
privileges capture needs, and restarts automatically if it stops.

```powershell
Get-ScheduledTask -TaskName Sumud        # status
Stop-ScheduledTask -TaskName Sumud       # stop
Unregister-ScheduledTask -TaskName Sumud # remove
```

The dashboard is at <http://127.0.0.1:8000/>.

## Testing the setup without capture

To verify the service and its auto-restart, retention, and dashboard wiring
without needing capture privileges or real traffic, run it in simulation mode:

```bash
sumud service --simulate --port 8000
```

This exercises the whole service path on generated traffic, so you can confirm
the dashboard comes up and alerts flow before pointing it at a live interface.

## Tuning

All thresholds and paths are flags on `sumud service` (see `sumud service --help`):

- `--host` / `--port`: where the dashboard binds.
- `--interface` / `--filter`: what to capture.
- `--db`: alert history location.
- `--retention-days`: how long to keep alerts (0 keeps them forever).
- `--port-scan-threshold`, `--syn-flood-threshold`, `--brute-force-threshold`:
  detector sensitivity.

Edit the service definition (the unit, plist, or task) to change these for the
installed service, then restart it.
