from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections import Counter, OrderedDict, deque
from typing import Any, Optional

import requests
from requests.adapters import HTTPAdapter

from common.config import ROOT, Config, effective
from common.store.sqlite import SQLiteStore


_ORIG_GET = requests.get
_ORIG_POST = requests.post
_ORIG_HEAD = requests.head

_SESSION_LOCK = threading.Lock()
_SHARED_SESSION: Optional[requests.Session] = None

_DISK_CACHE_MAX_ROWS = 2000
# Only external responses are reusable across models. A probe includes PhishAgent's own judgment.
_SHARED_RESPONSES = {"lookup", "web_search", "ocr", "jina_raw", "phish_agent_tavily", "typesafe"}
_BENCHMARK_TTL = 7 * 24 * 3600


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
CACHE_HITS: Counter = Counter()
_HITS_LOCK = threading.Lock()


def _count_hit(name: str) -> None:
    with _HITS_LOCK:
        CACHE_HITS[name] += 1


def cached_lookup(source: str, key: str | tuple, fn, *, cache=_lookup_cache) -> tuple:
    config = effective()
    shared = config.assistant.benchmark_cache_path
    lookup = (source, key)
    if shared:
        hit = cache_get(config, "lookup", json.dumps(lookup))
    else:
        hit = cache.get(lookup)
    if hit is not None:
        _count_hit(f"lookup.{source}")
        return tuple(hit)
    res = fn()
    if res[0] in ("hit", "no_match", "ok", "miss"):
        if shared:
            cache_set(config, "lookup", json.dumps(lookup), res)
        else:
            cache.set(lookup, res)
    return res


class _ApiCache(SQLiteStore):
    _init_lock = threading.Lock()
    _initialized: set[str] = set()

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_cache (
                namespace  TEXT NOT NULL,
                cache_key  TEXT NOT NULL,
                value      TEXT NOT NULL,
                created    REAL NOT NULL,
                expires_at REAL,
                PRIMARY KEY (namespace, cache_key)
            )
        """)
        conn.commit()


def _cache_target(config: Config, namespace: str, key: str) -> tuple[str, str, bool]:
    ac = config.assistant
    if key and ac.benchmark_cache_path and namespace in _SHARED_RESPONSES:
        return ac.benchmark_cache_path, hashlib.sha256(key.encode()).hexdigest(), True
    if os.environ.get("PYTEST_CURRENT_TEST") and ac.db_path == "store/data/sessions.sqlite":
        return "", key, False
    return ac.db_path, key, False


def cache_get(config: Config, namespace: str, cache_key: str) -> Any:
    path, cache_key, shared = _cache_target(config, namespace, cache_key)
    if not path or not cache_key:
        return None
    try:
        with _ApiCache(ROOT / path) as cache:
            conn = cache.connect()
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
            value = json.loads(raw_val)
            _count_hit(namespace)
            return value
    except (sqlite3.Error, json.JSONDecodeError):
        if shared:
            raise
        return None


def cache_set(
    config: Config,
    namespace: str,
    cache_key: str,
    value: Any,
    ttl_seconds: Optional[float] = None,
) -> None:
    path, cache_key, shared = _cache_target(config, namespace, cache_key)
    if not path or not cache_key:
        return
    if shared:
        ttl_seconds = _BENCHMARK_TTL
    now = time.time()
    exp = (now + ttl_seconds) if (ttl_seconds is not None and ttl_seconds > 0) else None
    try:
        payload = json.dumps(value, ensure_ascii=False)
        with _ApiCache(ROOT / path) as cache:
            conn = cache.connect()
            conn.execute(
                """
                INSERT OR REPLACE INTO api_cache(namespace, cache_key, value, created, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (namespace, cache_key, payload, now, exp),
            )
            if shared:
                conn.execute("CREATE INDEX IF NOT EXISTS api_cache_expiry ON api_cache(expires_at)")
                conn.execute("DELETE FROM api_cache WHERE expires_at <= ?", (now,))
            elif conn.execute("SELECT COUNT(*) FROM api_cache").fetchone()[0] > _DISK_CACHE_MAX_ROWS:
                conn.execute("DELETE FROM api_cache WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
                conn.execute("""
                    DELETE FROM api_cache WHERE rowid IN (
                        SELECT rowid FROM api_cache ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?
                    )
                """, (_DISK_CACHE_MAX_ROWS,))
            conn.commit()
    except sqlite3.Error:
        if shared:
            raise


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
