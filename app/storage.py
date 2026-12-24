"""Persistent scan records with PostgreSQL; SQLite is an explicit local fallback."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4


class Store:
    def __init__(self, url: str | None = None):
        self.url = url or os.getenv("DATABASE_URL", "sqlite:///scanner.db")
        self.sqlite = self.url.startswith("sqlite:///")
        self.placeholder = "?" if self.sqlite else "%s"

    @contextmanager
    def connect(self):
        if self.sqlite:
            connection = sqlite3.connect(self.url.removeprefix("sqlite:///"), timeout=10)
        else:
            import psycopg
            connection = psycopg.connect(self.url)
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        with self.connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY, url TEXT NOT NULL, created_at TEXT NOT NULL,
                    mode TEXT NOT NULL, report TEXT NOT NULL
                )
            """)

    def save(self, report: dict, mode: str) -> dict:
        record = {"id": str(uuid4()), "created_at": datetime.now(timezone.utc).isoformat(),
                  "mode": mode, **report}
        marks = ", ".join([self.placeholder] * 5)
        with self.connect() as connection:
            connection.execute(f"INSERT INTO scans (id, url, created_at, mode, report) VALUES ({marks})",
                               (record["id"], record["url"], record["created_at"], mode, json.dumps(record)))
        return record

    def get(self, id: str) -> dict | None:
        with self.connect() as connection:
            row = connection.execute(f"SELECT report FROM scans WHERE id = {self.placeholder}", (id,)).fetchone()
        return json.loads(row[0]) if row else None

    def list(self, limit: int) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(f"SELECT report FROM scans ORDER BY created_at DESC LIMIT {self.placeholder}", (limit,)).fetchall()
        return [{k: row[k] for k in ("id", "url", "created_at", "mode", "counts", "coverage")}
                for (raw,) in rows for row in [json.loads(raw)]]
