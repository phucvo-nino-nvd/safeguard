from __future__ import annotations

import sqlite3
import threading
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SQLiteStore(ABC):
    _init_lock: threading.Lock
    _initialized: set[str]

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._conn: sqlite3.Connection | None = None

    @abstractmethod
    def _ensure_schema(self, conn: sqlite3.Connection) -> None: ...

    def connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        with self._init_lock:
            if self._conn is not None:
                return self._conn
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            key = str(self.db_path.resolve())
            needs_init = key not in self._initialized or not self.db_path.is_file() or self.db_path.stat().st_size == 0
            conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA busy_timeout=5000")
                if needs_init:
                    self._ensure_schema(conn)
                    self._initialized.add(key)
            except Exception:
                conn.close()
                raise
            self._conn = conn
            return conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()
