from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Optional

import requests
from requests.adapters import HTTPAdapter

from common.config import ROOT, Config


_ORIG_GET = requests.get
_ORIG_POST = requests.post
_ORIG_HEAD = requests.head

_SESSION_LOCK = threading.Lock()
_SHARED_SESSION: Optional[requests.Session] = None

_CACHE_INIT_LOCK = threading.Lock()
_INITIALIZED_CACHE_DBS: set[str] = set()
_DISK_CACHE_MAX_ROWS = 2000


def drain_steps(steps):
    try:
        while True:
            next(steps)
    except StopIteration as stop:
        return stop.value


def http_session() -> requests.Session:
    global _SHARED_SESSION
    if _SHARED_SESSION is not None:
        return _SHARED_SESSION
    with _SESSION_LOCK:
        if _SHARED_SESSION is None:
            s = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32)
            s.mount("https://", adapter)
            s.mount("http://", adapter)
            _SHARED_SESSION = s
    return _SHARED_SESSION


def http_get(url: str, **kwargs: Any) -> requests.Response:
    if requests.get is not _ORIG_GET:
        return requests.get(url, **kwargs)
    return http_session().get(url, **kwargs)


def http_post(url: str, **kwargs: Any) -> requests.Response:
    if requests.post is not _ORIG_POST:
        return requests.post(url, **kwargs)
    return http_session().post(url, **kwargs)


def http_head(url: str, **kwargs: Any) -> requests.Response:
    if requests.head is not _ORIG_HEAD:
        return requests.head(url, **kwargs)
    return http_session().head(url, **kwargs)


class TTLCache:

    def __init__(self, max_size: int = 512, ttl_seconds: Optional[float] = 1800.0):
        self.max_size = max(1, int(max_size))
        self.ttl_seconds = ttl_seconds
        self._data: "OrderedDict[Any, tuple[float, Any]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: Any, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return default
            exp, val = item
            if exp and now >= exp:
                self._data.pop(key, None)
                return default
            self._data.move_to_end(key)
            return val

    def set(self, key: Any, value: Any, ttl_seconds: Optional[float] = None) -> None:
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        exp = (time.monotonic() + ttl) if (ttl is not None and ttl > 0) else 0.0
        with self._lock:
            self._data[key] = (exp, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_size:
                self._data.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


LOOKUP_TIMEOUT = (4.0, 8.0)
LOOKUP_USER_AGENT = "SafeGuard/1.0 (+buyer-protection; lookups only)"
LOOKUP_CACHE_TTL = 1800.0
_lookup_cache = TTLCache(max_size=512, ttl_seconds=LOOKUP_CACHE_TTL)


def cached_lookup(source: str, key: str, fn) -> tuple:
    hit = _lookup_cache.get((source, key))
    if hit is not None:
        return hit
    res = fn()
    if res[0] in ("hit", "no_match"):
        _lookup_cache.set((source, key), res, ttl_seconds=LOOKUP_CACHE_TTL)
    return res


def _disk_cache_enabled(config: Config) -> bool:
    if os.environ.get("PYTEST_CURRENT_TEST") and config.assistant.db_path == "store/data/sessions.sqlite":
        return False
    return True


def _cache_db_path(config: Config) -> Path:
    p = Path(config.assistant.db_path)
    return p if p.is_absolute() else (ROOT / p)


def _open_api_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    key = str(db_path.resolve())
    with _CACHE_INIT_LOCK:
        if key not in _INITIALIZED_CACHE_DBS:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_cache (
                    namespace  TEXT NOT NULL,
                    cache_key  TEXT NOT NULL,
                    value      TEXT NOT NULL,
                    created    REAL NOT NULL,
                    expires_at REAL,
                    PRIMARY KEY (namespace, cache_key)
                )
                """
            )
            conn.commit()
            _INITIALIZED_CACHE_DBS.add(key)
    return conn


def cache_get(config: Config, namespace: str, cache_key: str) -> Any:
    if not cache_key or not _disk_cache_enabled(config):
        return None
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_api_cache_conn(_cache_db_path(config))
        row = conn.execute(
            "SELECT value, expires_at FROM api_cache WHERE namespace=? AND cache_key=?",
            (namespace, cache_key),
        ).fetchone()
        if not row:
            return None
        raw_val, exp = row
        if exp is not None and time.time() >= float(exp):
            conn.execute(
                "DELETE FROM api_cache WHERE namespace=? AND cache_key=?",
                (namespace, cache_key),
            )
            conn.commit()
            return None
        return json.loads(raw_val)
    except (sqlite3.Error, json.JSONDecodeError):
        return None
    finally:
        if conn is not None:
            conn.close()


def cache_set(
    config: Config,
    namespace: str,
    cache_key: str,
    value: Any,
    ttl_seconds: Optional[float] = None,
) -> None:
    if not cache_key or not _disk_cache_enabled(config):
        return
    conn: Optional[sqlite3.Connection] = None
    now = time.time()
    exp = (now + ttl_seconds) if (ttl_seconds is not None and ttl_seconds > 0) else None
    try:
        payload = json.dumps(value, ensure_ascii=False)
        conn = _open_api_cache_conn(_cache_db_path(config))
        conn.execute(
            """
            INSERT OR REPLACE INTO api_cache(namespace, cache_key, value, created, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (namespace, cache_key, payload, now, exp),
        )
        cnt_row = conn.execute("SELECT COUNT(*) FROM api_cache").fetchone()
        if cnt_row and cnt_row[0] > _DISK_CACHE_MAX_ROWS:
            conn.execute("DELETE FROM api_cache WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
            cnt_row = conn.execute("SELECT COUNT(*) FROM api_cache").fetchone()
            if cnt_row and cnt_row[0] > _DISK_CACHE_MAX_ROWS:
                excess = cnt_row[0] - _DISK_CACHE_MAX_ROWS
                conn.execute(
                    """
                    DELETE FROM api_cache WHERE rowid IN (
                        SELECT rowid FROM api_cache ORDER BY created ASC LIMIT ?
                    )
                    """,
                    (excess,),
                )
        conn.commit()
    except sqlite3.Error:
        pass
    finally:
        if conn is not None:
            conn.close()


def is_demo_settings_locked() -> bool:
    return os.environ.get("DEMO_LOCK_GLOBAL_SETTINGS", "").strip().lower() in ("1", "true", "yes", "on")


def client_ip(request: Any) -> str:
    fwd = request.headers.get("x-forwarded-for", "") if hasattr(request, "headers") else ""
    if fwd:
        first = fwd.split(",", 1)[0].strip()
        if first:
            return first
    cli = getattr(request, "client", None)
    host = getattr(cli, "host", None)
    return str(host) if host else "unknown"


class SlidingWindowRateLimiter:

    def __init__(self, rpm: Optional[int] = None, window_seconds: float = 60.0):
        self._explicit_rpm = rpm
        self.window_seconds = window_seconds
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def limit_rpm(self) -> int:
        if self._explicit_rpm is not None:
            return max(0, int(self._explicit_rpm))
        raw = os.environ.get("RATE_LIMIT_RPM", "60").strip()
        try:
            return max(0, int(raw))
        except ValueError:
            return 60

    def allow(self, ip: str, bucket: str = "default", *, bypass_pytest: bool = True) -> tuple[bool, int]:
        if bypass_pytest and os.environ.get("PYTEST_CURRENT_TEST"):
            return True, 0
        limit = self.limit_rpm()
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (ip, bucket)
        with self._lock:
            if len(self._buckets) > 1024:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


def detect_image_mime(data: bytes) -> str:
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return "image/png"


def prepare_vision_image(raw: bytes, max_dim: int = 1280, quality: int = 85) -> tuple[bytes, str]:
    mime = detect_image_mime(raw)
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = np.frombuffer(raw, np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is not None:
            h, w = img.shape[:2]
            max_side = max(h, w)
            if max_side > max_dim or len(raw) > 500_000:
                if max_side > max_dim:
                    scale = float(max_dim) / max_side
                    img = cv2.resize(
                        img,
                        (max(1, int(w * scale)), max(1, int(h * scale))),
                        interpolation=cv2.INTER_AREA,
                    )
                ok, enc = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, quality])
                if ok:
                    enc_bytes = enc.tobytes()
                    if len(enc_bytes) < len(raw) or max_side > max_dim:
                        return enc_bytes, "image/jpeg"
    except Exception:  # noqa: BLE001
        pass
    return raw, mime
