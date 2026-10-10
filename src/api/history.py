"""Durable scan history.

The dashboard reads its figures from here. The previous implementation kept
scans in a dict on the API process, which meant every restart silently emptied
the dashboard and reset `/stats` to zero. For a demo that is a nuisance; for
something presented as a product it is a defect, because "no scans" and "we
forgot your scans" render identically.

This stores scans in SQLite through the standard library, so there is no new
dependency and no server to run. The design notes worth keeping:

* **Writes never break a scan.** A scan that succeeded must still be returned
  to the caller even if recording it fails, so `record` logs and swallows
  storage errors rather than turning a successful scan into a 500.
* **One row per scan, findings stored as JSON.** Findings are read back whole
  or not at all, and the shapes differ between scan kinds, so a column per
  field would be a migration treadmill for no query benefit.
* **Counts are computed in SQL where the whole table is involved.** Loading
  every scan into Python to count severities is what made the in-memory
  version O(all scans) on every dashboard poll.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from collections import Counter
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)

DEFAULT_PATH = os.environ.get(
    "SECURECODE_HISTORY_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "data", "scan_history.db"),
)

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id       TEXT PRIMARY KEY,
    scanned_at    TEXT,
    file_path     TEXT,
    language      TEXT,
    lines_scanned INTEGER DEFAULT 0,
    scan_time_ms  REAL,
    has_issues    INTEGER DEFAULT 0,
    finding_count INTEGER DEFAULT 0,
    -- 0 when the file did not parse. Such a scan examined nothing, so its
    -- lines must not be added to any "lines analysed" total: that would be
    -- counting work never done.
    parse_ok      INTEGER DEFAULT 1,
    payload       TEXT NOT NULL
);
-- No index on rowid: SQLite will not index it, and ORDER BY rowid DESC
-- already walks the table's own b-tree in reverse, which is what we want.

CREATE TABLE IF NOT EXISTS findings (
    scan_id  TEXT NOT NULL,
    severity TEXT,
    category TEXT,
    cwe_id   TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS counters (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
"""


class ScanHistory:
    """Scan records that survive a restart.

    ``limit`` bounds the table; the oldest rows are trimmed once it is
    exceeded, so an unattended instance cannot fill a disk.
    """

    def __init__(self, path: str = DEFAULT_PATH, limit: int = 500):
        self._path = path
        self._limit = limit
        self._lock = threading.Lock()
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._init_schema()

    # -- plumbing ---------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _init_schema(self) -> None:
        try:
            with self._lock, self._connect() as connection:
                connection.executescript(_SCHEMA)
                self._migrate(connection)
        except sqlite3.Error as exc:
            logger.error("scan history unavailable (%s): %s", self._path, exc)

    # Columns added after the first release. CREATE TABLE IF NOT EXISTS is a
    # no-op on an existing table, so a new column has to be added explicitly
    # or every query naming it fails against a database created earlier.
    _ADDED_COLUMNS = (
        ("scans", "parse_ok", "INTEGER DEFAULT 1"),
    )

    def _migrate(self, connection: sqlite3.Connection) -> None:
        for table, column, declaration in self._ADDED_COLUMNS:
            existing = {
                row["name"]
                for row in connection.execute(f"PRAGMA table_info({table})")
            }
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {declaration}"
                )
                logger.info("scan history: added %s.%s", table, column)

    # -- writes -----------------------------------------------------------

    def record(self, payload: dict) -> None:
        """Store one completed scan. Never raises into the request path."""
        scan_id = payload.get("scan_id")
        if not scan_id:
            return
        findings = payload.get("findings") or []
        try:
            with self._lock, self._connect() as connection:
                connection.execute(
                    """INSERT OR REPLACE INTO scans
                       (scan_id, scanned_at, file_path, language, lines_scanned,
                        scan_time_ms, has_issues, finding_count, parse_ok, payload)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        scan_id,
                        payload.get("scanned_at"),
                        payload.get("file_path"),
                        payload.get("language"),
                        int(payload.get("lines_scanned") or 0),
                        payload.get("scan_time_ms"),
                        1 if payload.get("has_issues") else 0,
                        len(findings),
                        0 if payload.get("parse_ok") is False else 1,
                        json.dumps(payload),
                    ),
                )
                connection.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
                connection.executemany(
                    "INSERT INTO findings (scan_id, severity, category, cwe_id) "
                    "VALUES (?,?,?,?)",
                    [
                        (
                            scan_id,
                            (f.get("severity") or "unknown"),
                            (f.get("category") or "unknown"),
                            (f.get("cwe_id") or "unmapped"),
                        )
                        for f in findings
                    ],
                )
                connection.execute(
                    """DELETE FROM scans WHERE scan_id IN (
                           SELECT scan_id FROM scans
                           ORDER BY rowid DESC LIMIT -1 OFFSET ?)""",
                    (self._limit,),
                )
        except sqlite3.Error as exc:
            # A scan that worked must not fail because recording it did not.
            logger.warning("failed to record scan %s: %s", scan_id, exc)

    def increment(self, name: str, amount: int = 1) -> None:
        """Bump a named counter, for things that are not scans."""
        try:
            with self._lock, self._connect() as connection:
                connection.execute(
                    "INSERT INTO counters(name, value) VALUES(?, ?) "
                    "ON CONFLICT(name) DO UPDATE SET value = value + ?",
                    (name, amount, amount),
                )
        except sqlite3.Error as exc:
            logger.warning("counter %s not updated: %s", name, exc)

    def counter(self, name: str) -> int:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT value FROM counters WHERE name = ?", (name,)
                ).fetchone()
                return int(row["value"]) if row else 0
        except sqlite3.Error:
            return 0

    # -- reads ------------------------------------------------------------

    def get(self, scan_id: str) -> Optional[dict]:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT payload FROM scans WHERE scan_id = ?", (scan_id,)
                ).fetchone()
        except sqlite3.Error as exc:
            logger.warning("history read failed: %s", exc)
            return None
        if not row:
            return None
        try:
            return json.loads(row["payload"])
        except ValueError:
            return None

    def recent(self, limit: int = 20) -> list[dict]:
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    "SELECT payload FROM scans ORDER BY rowid DESC LIMIT ?",
                    (max(1, limit),),
                ).fetchall()
        except sqlite3.Error as exc:
            logger.warning("history read failed: %s", exc)
            return []
        out = []
        for row in rows:
            try:
                out.append(json.loads(row["payload"]))
            except ValueError:
                continue
        return out

    def _group(self, connection: sqlite3.Connection, column: str) -> dict[str, int]:
        rows = connection.execute(
            f"SELECT {column} AS key, COUNT(*) AS n FROM findings GROUP BY {column}"
        ).fetchall()
        return {str(row["key"]): int(row["n"]) for row in rows}

    def stats(self) -> dict:
        """Aggregates over every stored scan, computed in SQL."""
        empty = {
            "total_scans": 0,
            "scans_not_parsed": 0,
            "vulnerabilities_found": 0,
            "lines_scanned": 0,
            "mean_scan_time_ms": 0.0,
            "by_severity": {level: 0 for level in SEVERITY_ORDER},
            "by_category": {},
            "by_cwe": {},
        }
        try:
            with self._connect() as connection:
                totals = connection.execute(
                    """SELECT COUNT(*) AS scans,
                              COALESCE(SUM(CASE WHEN parse_ok = 1
                                                THEN lines_scanned ELSE 0 END), 0) AS lines,
                              COALESCE(SUM(finding_count), 0) AS findings,
                              AVG(scan_time_ms) AS mean_ms,
                              COALESCE(SUM(CASE WHEN parse_ok = 0
                                                THEN 1 ELSE 0 END), 0) AS failed
                       FROM scans"""
                ).fetchone()
                by_severity = self._group(connection, "severity")
                by_category = self._group(connection, "category")
                by_cwe = self._group(connection, "cwe_id")
        except sqlite3.Error as exc:
            logger.warning("history stats failed: %s", exc)
            return empty

        return {
            "total_scans": int(totals["scans"] or 0),
            # Reported next to the rates it is excluded from, never folded in.
            "scans_not_parsed": int(totals["failed"] or 0),
            "vulnerabilities_found": int(totals["findings"] or 0),
            "lines_scanned": int(totals["lines"] or 0),
            "mean_scan_time_ms": round(float(totals["mean_ms"] or 0.0), 2),
            "by_severity": {
                level: by_severity.get(level, 0) for level in SEVERITY_ORDER
            },
            "by_category": dict(sorted(by_category.items())),
            "by_cwe": dict(sorted(by_cwe.items(), key=lambda kv: -kv[1])),
        }

    def clear(self) -> None:
        """Used by tests and by an explicit reset; not exposed as an endpoint."""
        try:
            with self._lock, self._connect() as connection:
                connection.execute("DELETE FROM findings")
                connection.execute("DELETE FROM scans")
                connection.execute("DELETE FROM counters")
        except sqlite3.Error as exc:
            logger.warning("history clear failed: %s", exc)
