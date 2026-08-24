"""Tests for the dashboard web server.

These start the real server on ephemeral ports in a background thread and verify
two things end to end: static files are served with sensible content types, and
the WebSocket stream delivers both ticks and alerts. A short, seeded simulated
source keeps the run fast and deterministic.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
import urllib.request
from collections.abc import Iterator
from typing import Any

import pytest

from sumud.models import Packet
from sumud.simulate import Simulator
from sumud.web import server as web_server

pytest.importorskip("websockets")
import websockets


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _finite_source() -> Iterator[Packet]:
    """An endless, lightly paced simulated source.

    The dashboard's real source is endless and paced; mirroring that here means
    events are still flowing when the test client connects, rather than all
    being broadcast before anyone is listening. Re-seeds per lap so every lap
    injects the three attack scenarios.
    """
    lap = 0
    while True:
        yield from Simulator(seed=42 + lap).stream(packets=400)
        lap += 1


class _Server:
    """Runs the dashboard server on a background thread for the duration."""

    def __init__(self) -> None:
        self.http_port = _free_port()
        # The WebSocket port is http_port + 1; make sure it is free too.
        self.ws_port = self.http_port + 1

    def __enter__(self) -> _Server:
        self._thread = threading.Thread(
            target=web_server.serve,
            kwargs={
                "host": "127.0.0.1",
                "port": self.http_port,
                "source": _finite_source(),
                "delay": 0.005,
                "db_path": ":memory:",
            },
            daemon=True,
        )
        self._thread.start()
        _wait_for_http(self.http_port)
        return self

    def __exit__(self, *_: object) -> None:
        # The server runs asyncio.run(); as a daemon thread it is torn down when
        # the test process exits. Nothing to join within the test.
        return None


def _wait_for_http(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("HTTP server did not start in time")


def test_static_index_is_served() -> None:
    with _Server() as srv, urllib.request.urlopen(
        f"http://127.0.0.1:{srv.http_port}/", timeout=3
    ) as resp:
        assert resp.status == 200
        body = resp.read().decode("utf-8")
    assert "SUMUD" in body
    assert "packet pulse" in body


def test_static_assets_have_content_types() -> None:
    with _Server() as srv:
        base = f"http://127.0.0.1:{srv.http_port}"
        for path, expected in [
            ("/style.css", "text/css"),
            ("/app.js", "javascript"),
            ("/fonts/Orbitron.ttf", "ttf"),
        ]:
            with urllib.request.urlopen(base + path, timeout=3) as resp:
                assert resp.status == 200
                assert expected in resp.headers.get("Content-Type", "")


def test_websocket_streams_ticks_and_alerts() -> None:
    with _Server() as srv:
        ticks, rules = asyncio.run(_collect(srv.ws_port))
    assert ticks > 0
    # The seeded simulation injects all three attack scenarios.
    assert {"port-scan", "syn-flood", "brute-force"} <= rules


async def _collect(ws_port: int) -> tuple[int, set[str]]:
    ticks = 0
    rules: set[str] = set()
    url = f"ws://127.0.0.1:{ws_port}/"
    # Retry briefly in case the WebSocket server binds a moment after HTTP.
    for _ in range(20):
        try:
            conn = await websockets.connect(url)
            break
        except OSError:
            await asyncio.sleep(0.1)
    else:
        raise RuntimeError("WebSocket server did not start in time")

    async with conn as ws:
        end = time.monotonic() + 8
        while time.monotonic() < end:
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=3)
            except (TimeoutError, asyncio.TimeoutError):
                break
            except websockets.ConnectionClosed:
                break
            msg = json.loads(raw)
            if msg["type"] == "tick":
                ticks += 1
            elif msg["type"] == "alert":
                rules.add(msg["alert"]["rule"])
            if {"port-scan", "syn-flood", "brute-force"} <= rules and ticks > 50:
                break
    return ticks, rules


def _get_json(port: int, path: str) -> dict[str, Any]:
    import json as _json
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:
        data: dict[str, Any] = _json.loads(resp.read())
        return data


def test_api_stats_endpoint() -> None:
    with _Server() as srv:
        # Give the engine a moment to raise some alerts into the store.
        time.sleep(3.0)
        stats = _get_json(srv.http_port, "/api/stats")
    assert "total" in stats
    assert "by_rule" in stats
    assert "by_severity" in stats
    assert "top_sources" in stats


def test_api_alerts_endpoint_and_detail() -> None:
    with _Server() as srv:
        time.sleep(3.0)
        listing = _get_json(srv.http_port, "/api/alerts?limit=5")
        assert "alerts" in listing
        assert listing["alerts"], "expected at least one alert"

        first = listing["alerts"][0]
        assert "id" in first
        detail = _get_json(srv.http_port, f"/api/alerts/{first['id']}")
        # Detail must include evidence and knowledge material.
        assert detail["id"] == first["id"]
        assert "evidence" in detail
        assert "knowledge" in detail
        assert detail["knowledge"] is not None
        assert detail["knowledge"]["title"]


def test_api_knowledge_endpoint() -> None:
    with _Server() as srv:
        data = _get_json(srv.http_port, "/api/knowledge/port-scan")
    assert data["title"] == "Port Scan"
    assert data["mitigations"]


def test_api_unknown_alert_is_404() -> None:
    import urllib.error
    with _Server() as srv:
        try:
            _get_json(srv.http_port, "/api/alerts/999999")
            raised = False
        except urllib.error.HTTPError as exc:
            raised = exc.code == 404
    assert raised


def test_api_export_json() -> None:
    with _Server() as srv:
        time.sleep(3.0)
        with urllib.request.urlopen(
            f"http://127.0.0.1:{srv.http_port}/api/export/json", timeout=3
        ) as resp:
            assert resp.status == 200
            assert "json" in resp.headers.get("Content-Type", "")
            body = json.loads(resp.read())
    assert isinstance(body, list)


def test_api_export_csv() -> None:
    with _Server() as srv:
        time.sleep(3.0)
        with urllib.request.urlopen(
            f"http://127.0.0.1:{srv.http_port}/api/export/csv", timeout=3
        ) as resp:
            assert resp.status == 200
            assert "csv" in resp.headers.get("Content-Type", "")
            text = resp.read().decode("utf-8")
    assert "rule" in text.splitlines()[0]
