"""Alert storage and history.

Persists every alert to a SQLite database so findings survive restarts and can
be searched, filtered, and aggregated after the fact. SQLite is part of the
standard library, so this adds no dependency.

The store is deliberately small and synchronous. Writes happen on the engine's
thread as alerts are raised; reads happen when the dashboard or CLI queries
history. SQLite handles the concurrency with its own locking, and a short busy
timeout keeps brief contention from raising.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sumud.models import Alert, Severity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL    NOT NULL,
    rule       TEXT    NOT NULL,
    severity   TEXT    NOT NULL,
    src_ip     TEXT    NOT NULL,
    dst_ip     TEXT    NOT NULL DEFAULT '',
    protocol   TEXT    NOT NULL DEFAULT '',
    summary    TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '{}',
    evidence   TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts       ON alerts (ts);
CREATE INDEX IF NOT EXISTS idx_alerts_rule     ON alerts (rule);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip   ON alerts (src_ip);
"""


@dataclass(slots=True)
class StoredAlert:
    """An alert as read back from the database, with its assigned id."""

    id: int
    ts: float
    rule: str
    severity: str
    src_ip: str
    dst_ip: str
    protocol: str
    summary: str
    detail: dict[str, Any]
    evidence: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "rule": self.rule,
            "severity": self.severity,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "summary": self.summary,
            "detail": self.detail,
            "evidence": self.evidence,
        }


class AlertStore:
    """A SQLite-backed store for alerts.

    Parameters
    ----------
    path : str | Path
        Database file path. Use ``":memory:"`` for an ephemeral store (tests).
    """

    def __init__(self, path: str | Path = "sumud.db") -> None:
        self._path = str(path)
        # check_same_thread=False lets the engine thread write while the server
        # thread reads; a lock serializes access from our side to be safe.
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 3000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            try:
                yield cur
                self._conn.commit()
            finally:
                cur.close()

    # ---- writes --------------------------------------------------------

    def add(self, alert: Alert) -> int:
        """Persist an alert and return its assigned id."""
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO alerts
                    (ts, rule, severity, src_ip, dst_ip, protocol,
                     summary, detail, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.ts,
                    alert.rule,
                    alert.severity.value,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.protocol,
                    alert.summary,
                    json.dumps(alert.detail),
                    json.dumps(alert.evidence),
                ),
            )
            return int(cur.lastrowid or 0)

    # ---- reads ---------------------------------------------------------

    def get(self, alert_id: int) -> StoredAlert | None:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
            row = cur.fetchone()
        return _row_to_alert(row) if row else None

    def query(
        self,
        *,
        rule: str | None = None,
        severity: str | None = None,
        src_ip: str | None = None,
        since: float | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[StoredAlert]:
        """Return stored alerts matching the given filters, newest first."""
        clauses: list[str] = []
        params: list[Any] = []
        if rule:
            clauses.append("rule = ?")
            params.append(rule)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM alerts {where} "
            "ORDER BY id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        with self._cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return [_row_to_alert(r) for r in rows]

    def count(self) -> int:
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM alerts")
            row = cur.fetchone()
        return int(row["n"]) if row else 0

    def stats(self) -> dict[str, Any]:
        """Return aggregate statistics for the dashboard.

        Includes totals, a per-rule breakdown, a per-severity breakdown, and the
        most active source addresses.
        """
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM alerts")
            total = int(cur.fetchone()["n"])

            cur.execute(
                "SELECT rule, COUNT(*) AS n FROM alerts GROUP BY rule "
                "ORDER BY n DESC"
            )
            by_rule = {r["rule"]: int(r["n"]) for r in cur.fetchall()}

            cur.execute(
                "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
            )
            by_severity = {r["severity"]: int(r["n"]) for r in cur.fetchall()}

            cur.execute(
                "SELECT src_ip, COUNT(*) AS n FROM alerts GROUP BY src_ip "
                "ORDER BY n DESC LIMIT 10"
            )
            top_sources = [
                {"src_ip": r["src_ip"], "count": int(r["n"])}
                for r in cur.fetchall()
            ]

        # Order severities by their defined ranking, not alphabetically.
        ordered_severity = {
            level.value: by_severity.get(level.value, 0) for level in Severity
        }

        return {
            "total": total,
            "by_rule": by_rule,
            "by_severity": ordered_severity,
            "top_sources": top_sources,
        }

    def clear(self) -> None:
        with self._cursor() as cur:
            cur.execute("DELETE FROM alerts")

    def export_csv(self) -> str:
        """Return all alerts as a CSV document (newest first).

        Evidence and detail are JSON-encoded into single cells so the row stays
        flat and spreadsheet-friendly while preserving the full record.
        """
        import csv
        import io

        rows = self.query(limit=1_000_000)
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([
            "id", "ts", "rule", "severity", "src_ip", "dst_ip",
            "protocol", "summary", "detail", "evidence",
        ])
        for a in rows:
            writer.writerow([
                a.id, a.ts, a.rule, a.severity, a.src_ip, a.dst_ip,
                a.protocol, a.summary,
                json.dumps(a.detail), json.dumps(a.evidence),
            ])
        return buffer.getvalue()

    def export_json(self) -> str:
        """Return all alerts as a JSON array (newest first)."""
        rows = self.query(limit=1_000_000)
        return json.dumps([a.to_dict() for a in rows], indent=2)


def _row_to_alert(row: sqlite3.Row) -> StoredAlert:
    return StoredAlert(
        id=int(row["id"]),
        ts=float(row["ts"]),
        rule=str(row["rule"]),
        severity=str(row["severity"]),
        src_ip=str(row["src_ip"]),
        dst_ip=str(row["dst_ip"]),
        protocol=str(row["protocol"]),
        summary=str(row["summary"]),
        detail=json.loads(row["detail"]),
        evidence=json.loads(row["evidence"]),
    )


__all__ = ["AlertStore", "StoredAlert"]
