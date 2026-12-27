"""SQLite persistence for crawl state, discovered endpoints, and forms."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class ScanStateDB:
    """Lightweight SQLite store allowing scans to persist and resume discovery state."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoints (
                url TEXT PRIMARY KEY,
                method TEXT DEFAULT 'GET',
                source TEXT DEFAULT 'crawl',
                params_json TEXT DEFAULT '[]'
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS forms (
                action TEXT,
                method TEXT,
                fields_json TEXT,
                has_csrf INTEGER,
                PRIMARY KEY (action, method)
            )
            """
        )
        self.conn.commit()

    def add_endpoint(
        self,
        url: str,
        method: str = "GET",
        source: str = "crawl",
        params: list[str] | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO endpoints (url, method, source, params_json) VALUES (?, ?, ?, ?)",
            (url, method.upper(), source, json.dumps(params or [])),
        )
        self.conn.commit()

    def add_form(
        self,
        action: str,
        method: str,
        fields: list[str],
        has_csrf: bool,
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO forms (action, method, fields_json, has_csrf) VALUES (?, ?, ?, ?)",
            (action, method.upper(), json.dumps(fields), int(has_csrf)),
        )
        self.conn.commit()

    def list_endpoints(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT url, method, source, params_json FROM endpoints").fetchall()
        return [
            {"url": r[0], "method": r[1], "source": r[2], "params": json.loads(r[3])}
            for r in rows
        ]

    def list_forms(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT action, method, fields_json, has_csrf FROM forms").fetchall()
        return [
            {"action": r[0], "method": r[1], "fields": json.loads(r[2]), "has_csrf": bool(r[3])}
            for r in rows
        ]

    def close(self) -> None:
        self.conn.close()
