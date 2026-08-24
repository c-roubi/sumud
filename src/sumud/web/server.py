"""Dashboard web server.

Serves the static dashboard over HTTP, exposes a small JSON API for history and
statistics, and streams live events to the browser over a WebSocket. Traffic is
produced by the simulator by default so the dashboard always has something to
show; the same wiring accepts a live capture source, so ``--live`` can drive it.

Only ``websockets`` is required beyond the standard library. Alerts are persisted
to SQLite via :class:`~sumud.storage.AlertStore`, giving the API searchable
history and aggregate stats.

Live events over the WebSocket:

* ``{"type": "tick",  "ts": ..., "protocol": ..., "packets": N}``  per packet
* ``{"type": "alert", "alert": {...}}``                            per alert

JSON API (HTTP GET):

* ``/api/alerts``            recent alerts, with optional filters
* ``/api/alerts/{id}``       one alert with full evidence and knowledge
* ``/api/stats``             aggregate counts for the charts
* ``/api/knowledge/{rule}``  explanatory material for a rule
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from sumud.engine import Engine
from sumud.knowledge import knowledge_for
from sumud.models import Packet
from sumud.simulate import Simulator
from sumud.storage import AlertStore

_STATIC_DIR = Path(__file__).parent / "static"
_SIM_PACKET_DELAY = 0.02  # seconds between simulated packets


def _static_source(seed: int | None) -> Iterator[Packet]:
    """Default packet source: an endless simulated stream."""
    lap = 0
    while True:
        sim = Simulator(seed=None if seed is None else seed + lap)
        yield from sim.stream(packets=500)
        lap += 1


class _Broadcaster:
    """Fans out JSON events to all connected WebSocket clients."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._clients: set[Any] = set()
        self._lock = threading.Lock()

    def register(self, websocket: Any) -> None:
        with self._lock:
            self._clients.add(websocket)

    def unregister(self, websocket: Any) -> None:
        with self._lock:
            self._clients.discard(websocket)

    def publish(self, event: dict[str, Any]) -> None:
        """Schedule a broadcast from any thread onto the event loop."""
        payload = json.dumps(event)
        self._loop.call_soon_threadsafe(self._spawn_broadcast, payload)

    def _spawn_broadcast(self, payload: str) -> None:
        asyncio.ensure_future(self._broadcast(payload))  # noqa: RUF006

    async def _broadcast(self, payload: str) -> None:
        with self._lock:
            targets = list(self._clients)
        for websocket in targets:
            try:
                await websocket.send(payload)
            except Exception:  # noqa: BLE001 - drop dead clients silently
                self.unregister(websocket)


def _run_engine(
    broadcaster: _Broadcaster,
    store: AlertStore,
    source: Iterator[Packet],
    stop: threading.Event,
    delay: float,
) -> None:
    """Drive the engine over *source*, persisting and publishing each alert.

    Runs on a worker thread. Honors *stop* so the server can shut down cleanly.
    """
    engine = Engine()

    def on_alert(alert: Any) -> None:
        # Persist first so the broadcast can carry the database id, letting the
        # browser request full detail for this exact alert.
        alert_id = store.add(alert)
        payload = alert.to_dict()
        payload["id"] = alert_id
        broadcaster.publish({"type": "alert", "alert": payload})

    for packet in source:
        if stop.is_set():
            return
        engine.feed(packet, on_alert)
        broadcaster.publish(
            {
                "type": "tick",
                "ts": packet.ts,
                "protocol": packet.protocol,
                "packets": engine.stats.packets,
            }
        )
        if delay:
            stop.wait(delay)


class _DashboardHandler(SimpleHTTPRequestHandler):
    """Serves static files and the JSON API.

    The store is attached as a class attribute by :func:`serve` before the
    server starts, so every request handler instance can reach it.
    """

    store: AlertStore | None = None

    def log_message(self, *_: Any) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            self._handle_api(parsed.path, parse_qs(parsed.query))
            return
        super().do_GET()

    # ---- API routing ---------------------------------------------------

    def _handle_api(self, path: str, query: dict[str, list[str]]) -> None:
        try:
            if path == "/api/alerts":
                self._send_json(self._api_alerts(query))
            elif path.startswith("/api/alerts/"):
                self._api_alert_detail(path.rsplit("/", 1)[-1])
            elif path == "/api/stats":
                self._send_json(self._api_stats())
            elif path.startswith("/api/knowledge/"):
                self._api_knowledge(path.rsplit("/", 1)[-1])
            elif path == "/api/export/json":
                self._api_export("json")
            elif path == "/api/export/csv":
                self._api_export("csv")
            else:
                self._send_json({"error": "not found"}, status=404)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback
            self._send_json({"error": str(exc)}, status=500)

    def _api_export(self, fmt: str) -> None:
        store = self._require_store()
        if fmt == "csv":
            body = store.export_csv().encode("utf-8")
            content_type = "text/csv"
            filename = "sumud-alerts.csv"
        else:
            body = store.export_json().encode("utf-8")
            content_type = "application/json"
            filename = "sumud-alerts.json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header(
            "Content-Disposition", f'attachment; filename="{filename}"'
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _api_alerts(self, query: dict[str, list[str]]) -> dict[str, Any]:
        store = self._require_store()

        def first(name: str) -> str | None:
            values = query.get(name)
            return values[0] if values else None

        limit = min(int(first("limit") or 100), 500)
        offset = int(first("offset") or 0)
        alerts = store.query(
            rule=first("rule"),
            severity=first("severity"),
            src_ip=first("src_ip"),
            limit=limit,
            offset=offset,
        )
        return {"alerts": [a.to_dict() for a in alerts]}

    def _api_alert_detail(self, raw_id: str) -> None:
        store = self._require_store()
        try:
            alert_id = int(raw_id)
        except ValueError:
            self._send_json({"error": "invalid id"}, status=400)
            return
        stored = store.get(alert_id)
        if stored is None:
            self._send_json({"error": "not found"}, status=404)
            return
        payload = stored.to_dict()
        knowledge = knowledge_for(stored.rule)
        payload["knowledge"] = knowledge.to_dict() if knowledge else None
        self._send_json(payload)

    def _api_stats(self) -> dict[str, Any]:
        return self._require_store().stats()

    def _api_knowledge(self, rule: str) -> None:
        knowledge = knowledge_for(rule)
        if knowledge is None:
            self._send_json({"error": "unknown rule"}, status=404)
            return
        self._send_json(knowledge.to_dict())

    # ---- helpers -------------------------------------------------------

    def _require_store(self) -> AlertStore:
        if self.store is None:  # pragma: no cover - defensive
            raise RuntimeError("alert store is not configured")
        return self.store

    def _send_json(self, data: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_http_server(host: str, port: int, store: AlertStore) -> HTTPServer:
    _DashboardHandler.store = store
    handler = partial(_DashboardHandler, directory=str(_STATIC_DIR))
    server = HTTPServer((host, port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


async def _serve_async(
    host: str,
    ws_port: int,
    store: AlertStore,
    source: Iterator[Packet],
    delay: float,
) -> None:
    import websockets

    loop = asyncio.get_running_loop()
    broadcaster = _Broadcaster(loop)
    stop = threading.Event()

    async def handler(websocket: Any) -> None:
        broadcaster.register(websocket)
        try:
            await websocket.wait_closed()
        finally:
            broadcaster.unregister(websocket)

    worker = threading.Thread(
        target=_run_engine,
        args=(broadcaster, store, source, stop, delay),
        daemon=True,
    )
    worker.start()

    async with websockets.serve(handler, host, ws_port):
        try:
            await asyncio.Future()  # run until cancelled
        finally:
            stop.set()


def _write_ws_port(ws_port: int) -> None:
    """Write the WebSocket port into a tiny JS file the page reads on load."""
    config = _STATIC_DIR / "config.js"
    config.write_text(f"window.SUMUD_WS_PORT = {ws_port};\n", encoding="utf-8")


def serve(
    host: str = "127.0.0.1",
    port: int = 8000,
    seed: int | None = None,
    source: Iterator[Packet] | None = None,
    delay: float = _SIM_PACKET_DELAY,
    db_path: str = "sumud.db",
) -> None:
    """Serve the dashboard until interrupted.

    Parameters
    ----------
    host, port : str, int
        Where to bind. HTTP listens on ``port``; the WebSocket on ``port + 1``.
    seed : int | None
        Seed for the default simulated source (ignored if *source* is given).
    source : Iterator[Packet] | None
        Packet source. Defaults to an endless simulated stream; pass a live
        capture stream to drive the dashboard from real traffic.
    delay : float
        Delay between packets, to pace the simulation for readability.
    db_path : str
        SQLite database file for alert history. Use ``":memory:"`` for an
        ephemeral store.
    """
    packets = source if source is not None else _static_source(seed)
    ws_port = port + 1
    store = AlertStore(db_path)

    http_server = _start_http_server(host, port, store)
    _write_ws_port(ws_port)

    url = f"http://{host}:{port}/"
    print(f"Sumud dashboard: {url}")
    print(f"WebSocket stream: ws://{host}:{ws_port}/")
    print(f"Alert history: {db_path}")
    print("Press Ctrl-C to stop.")

    try:
        asyncio.run(_serve_async(host, ws_port, store, packets, delay))
    finally:
        http_server.shutdown()
        store.close()
