"""Long-running service supervisor.

Runs Sumud continuously as a background service: live capture feeding the
detection engine, alerts persisted to the database, and the web dashboard
served for as long as the machine is up. It is designed to be launched by an
operating-system service manager (systemd, launchd, or the Windows service
layer) and to stay healthy across the days and weeks such a deployment implies.

Two concerns make a long-running process different from a one-shot command:

* **Resilience.** Transient failures - a capture backend hiccup, a network
  interface flapping - should not take the service down permanently. The
  supervisor catches such failures, backs off, and restarts the worker, up to a
  configurable limit, so a momentary problem self-heals while a persistent one
  still surfaces rather than looping forever.

* **Bounded growth.** An alert store that only ever grows will, over months,
  consume unbounded disk. The supervisor periodically prunes alerts older than a
  configurable retention window, keeping the database size stable for
  indefinite operation.

Logging goes to stdout in a simple structured form; the service managers capture
it into the platform's normal logging facility (journald, syslog, Windows
Event Log, or a redirected file), so operators read Sumud's logs the same way
they read any other service's.
"""

from __future__ import annotations

import contextlib
import logging
import signal
import sys
import threading
import time
from dataclasses import dataclass
from types import FrameType

from sumud.storage import AlertStore

logger = logging.getLogger("sumud.service")

# Restart policy: if the worker fails more than this many times inside the
# window, the supervisor gives up rather than hot-looping on a fatal condition.
_MAX_RESTARTS = 5
_RESTART_WINDOW_SECONDS = 300.0
_BACKOFF_BASE_SECONDS = 2.0
_BACKOFF_MAX_SECONDS = 60.0


@dataclass(slots=True)
class ServiceConfig:
    """Configuration for a long-running service instance."""

    host: str = "127.0.0.1"
    port: int = 8000
    interface: str | None = None
    bpf_filter: str | None = None
    simulate: bool = False
    db_path: str = "sumud.db"
    # Alerts older than this many days are pruned. 0 disables pruning.
    retention_days: int = 30
    # How often to run the pruning sweep.
    prune_interval_seconds: float = 3600.0
    port_scan_threshold: int = 15
    syn_flood_threshold: int = 100
    brute_force_threshold: int = 5


def _configure_logging() -> None:
    """Send structured logs to stdout for the service manager to capture."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    root = logging.getLogger("sumud")
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)


class _Pruner(threading.Thread):
    """Background thread that periodically prunes old alerts.

    Keeps the database bounded so the service can run for months without the
    store growing without limit. Runs as a daemon so it never blocks shutdown.
    """

    def __init__(self, config: ServiceConfig, stop: threading.Event) -> None:
        super().__init__(name="sumud-pruner", daemon=True)
        self._config = config
        self._stop_event = stop

    def run(self) -> None:
        if self._config.retention_days <= 0:
            logger.info("alert pruning disabled (retention_days=0)")
            return
        # Wait one interval before the first sweep so startup stays cheap.
        while not self._stop_event.wait(self._config.prune_interval_seconds):
            try:
                removed = self._prune_once()
                if removed:
                    logger.info("pruned %d alert(s) past retention", removed)
            except Exception:
                logger.exception("alert pruning failed; will retry next cycle")

    def _prune_once(self) -> int:
        cutoff = time.time() - self._config.retention_days * 86400
        store = AlertStore(self._config.db_path)
        try:
            before = store.count()
            # Delete rows older than the cutoff via a direct query.
            with store._cursor() as cur:
                cur.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
            after = store.count()
        finally:
            store.close()
        return max(0, before - after)


class Service:
    """Supervises the dashboard worker and the pruning thread.

    The public surface is a single :meth:`run` call that blocks until the
    service is asked to stop (via SIGTERM/SIGINT) or the worker fails
    irrecoverably.
    """

    def __init__(self, config: ServiceConfig) -> None:
        self.config = config
        self._stop = threading.Event()
        self._restart_times: list[float] = []

    def _install_signal_handlers(self) -> None:
        def handle(signum: int, _frame: FrameType | None) -> None:
            logger.info("received signal %s; shutting down", signum)
            self._stop.set()

        # SIGTERM is what systemd/launchd send to stop a service; SIGINT covers
        # a foreground Ctrl-C. Windows delivers CTRL_BREAK as SIGBREAK.
        for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None:
                # Not on the main thread, or unsupported: skip quietly.
                with contextlib.suppress(ValueError, OSError):
                    signal.signal(sig, handle)

    def _should_keep_restarting(self) -> bool:
        """Return whether another restart is within the failure budget."""
        now = time.monotonic()
        self._restart_times = [
            t for t in self._restart_times if now - t < _RESTART_WINDOW_SECONDS
        ]
        return len(self._restart_times) < _MAX_RESTARTS

    def _backoff_seconds(self) -> float:
        """Exponential backoff based on recent restart count."""
        n = len(self._restart_times)
        return float(min(_BACKOFF_BASE_SECONDS * (2**n), _BACKOFF_MAX_SECONDS))

    def _build_source(self) -> object:
        """Construct the packet source: live capture or the simulator."""
        if self.config.simulate:
            from sumud.web.server import _static_source

            return _static_source(seed=None)

        from sumud.capture import LiveCapture

        capture = LiveCapture(
            interface=self.config.interface,
            bpf_filter=self.config.bpf_filter,
        )
        return capture.stream()

    def _run_worker(self) -> None:
        """Run the dashboard server once; returns when it stops or raises."""
        from sumud.web.server import serve

        source = self._build_source()
        # delay=0 for live (real packets set their own pace); a small delay for
        # simulation keeps the dashboard readable.
        delay = 0.0 if not self.config.simulate else 0.02
        serve(
            host=self.config.host,
            port=self.config.port,
            source=source,  # type: ignore[arg-type]
            delay=delay,
            db_path=self.config.db_path,
        )

    def run(self) -> int:
        """Run the service until stopped. Returns a process exit code."""
        _configure_logging()
        self._install_signal_handlers()

        mode = "simulation" if self.config.simulate else "live capture"
        logger.info(
            "starting Sumud service: %s on %s:%d (db=%s)",
            mode,
            self.config.host,
            self.config.port,
            self.config.db_path,
        )
        if not self.config.simulate and self.config.interface:
            logger.info("capturing on interface %s", self.config.interface)

        pruner = _Pruner(self.config, self._stop)
        pruner.start()

        while not self._stop.is_set():
            started = time.monotonic()
            try:
                # serve() blocks until interrupted. In a service context, the
                # signal handler sets the stop event and raises KeyboardInterrupt
                # inside serve(), which returns control here.
                worker = threading.Thread(
                    target=self._run_worker, name="sumud-worker", daemon=True
                )
                worker.start()
                # Wait for either a stop request or worker death.
                while worker.is_alive() and not self._stop.is_set():
                    worker.join(timeout=1.0)
                if self._stop.is_set():
                    logger.info("stop requested; service exiting cleanly")
                    return 0
                # Worker died on its own: treat as a failure to be supervised.
                raise RuntimeError("dashboard worker exited unexpectedly")
            except Exception:
                ran_for = time.monotonic() - started
                logger.exception("worker failed after %.0fs", ran_for)
                # A worker that ran a long time then failed resets the budget;
                # rapid repeated failures exhaust it.
                if ran_for > _RESTART_WINDOW_SECONDS:
                    self._restart_times.clear()
                self._restart_times.append(time.monotonic())
                if not self._should_keep_restarting():
                    logger.error(
                        "too many restarts in %.0fs; giving up",
                        _RESTART_WINDOW_SECONDS,
                    )
                    return 1
                backoff = self._backoff_seconds()
                logger.info("restarting worker in %.0fs", backoff)
                if self._stop.wait(backoff):
                    return 0

        return 0


def run_service(config: ServiceConfig) -> int:
    """Entry point: build and run a service from *config*."""
    return Service(config).run()


__all__ = ["Service", "ServiceConfig", "run_service"]
