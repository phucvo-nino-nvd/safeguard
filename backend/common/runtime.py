"""Shared runtime infrastructure: pooled HTTP client, bounded TTL cache, SQLite API cache, locks & rate limit."""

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

from core.config import ROOT, Config
from core.domains import is_private_ip
from core.logging import get_logger

log = get_logger("runtime")

# Capture original module-level helpers at import time so monkeypatch.setattr(requests, "get", ...)
# in unit tests keeps working transparently alongside runtime HTTP connection pooling.
_ORIG_GET = requests.get
_ORIG_POST = requests.post
_ORIG_HEAD = requests.head

_SESSION_LOCK = threading.Lock()
_SHARED_SESSION: Optional[requests.Session] = None
_LOCAL_SESSION_LOCK = threading.Lock()
_LOCAL_SESSION: Optional[requests.Session] = None

_CACHE_INIT_LOCK = threading.Lock()
_INITIALIZED_CACHE_DBS: set[str] = set()
_DISK_CACHE_MAX_ROWS = 2000

_INTEL_LOCK = threading.Lock()
_INTEL_GEN = 0


def bump_intel_version() -> None:
    """Increment the in-process ThreatIntel generation counter after feed sync/report."""
    global _INTEL_GEN
    with _INTEL_LOCK:
        _INTEL_GEN += 1


def intel_version(db_path: str | Path) -> str:
    """Return a cache-busting version string combining in-process gen and ThreatIntel DB stat."""
    with _INTEL_LOCK:
        gen = _INTEL_GEN
    p = Path(db_path)
    if not p.is_absolute():
        p = ROOT / p
    mtime_ns, size = 0, 0
    try:
        if p.is_file():
            st = p.stat()
            mtime_ns, size = st.st_mtime_ns, st.st_size
    except OSError:
        mtime_ns, size = 0, 0
    return f"{gen}:{mtime_ns}:{size}"


def http_session() -> requests.Session:
    """Return process-wide pooled requests.Session for TCP/TLS connection reuse."""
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
    """Pooled GET that respects pytest monkeypatches on requests.get."""
    if requests.get is not _ORIG_GET:
        return requests.get(url, **kwargs)
    return http_session().get(url, **kwargs)


def http_post(url: str, **kwargs: Any) -> requests.Response:
    """Pooled POST that respects pytest monkeypatches on requests.post."""
    if requests.post is not _ORIG_POST:
        return requests.post(url, **kwargs)
    return http_session().post(url, **kwargs)


def _local_http_session() -> requests.Session:
    """Return a pooled requests.Session with trust_env=False for local loopback calls."""
    global _LOCAL_SESSION
    if _LOCAL_SESSION is not None:
        return _LOCAL_SESSION
    with _LOCAL_SESSION_LOCK:
        if _LOCAL_SESSION is None:
            s = requests.Session()
            s.trust_env = False
            adapter = HTTPAdapter(pool_connections=4, pool_maxsize=8)
            s.mount("https://", adapter)
            s.mount("http://", adapter)
            _LOCAL_SESSION = s
    return _LOCAL_SESSION


def http_post_local(url: str, **kwargs: Any) -> requests.Response:
    """Pooled POST for local Ollama calls (trust_env=False, allow_redirects=False)."""
    kwargs["allow_redirects"] = False
    if requests.post is not _ORIG_POST:
        return requests.post(url, **kwargs)
    return _local_http_session().post(url, **kwargs)


def http_head(url: str, **kwargs: Any) -> requests.Response:
    """Pooled HEAD that respects pytest monkeypatches on requests.head."""
    if requests.head is not _ORIG_HEAD:
        return requests.head(url, **kwargs)
    return http_session().head(url, **kwargs)


class TTLCache:
    """Thread-safe bounded LRU + TTL in-memory cache."""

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


def _disk_cache_enabled(config: Config) -> bool:
    if os.environ.get("PYTEST_CURRENT_TEST") and config.assistant.db_path == "data/scop3_sessions.sqlite":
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
    """Fetch JSON-serialized cached entry from SQLite ``api_cache``; returns None on miss/expired/error."""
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
    except Exception as exc:  # noqa: BLE001 — cache failures must never break analysis
        log.debug("api_cache get skipped (%s/%s): %s", namespace, cache_key, exc)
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
    """Persist JSON-serialized entry into SQLite ``api_cache`` (bounded at 2000 rows)."""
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
    except Exception as exc:  # noqa: BLE001
        log.debug("api_cache set skipped (%s/%s): %s", namespace, cache_key, exc)
    finally:
        if conn is not None:
            conn.close()


def is_demo_settings_locked() -> bool:
    """Return True when global settings/feed-sync endpoints are locked down for shared public demos."""
    return os.environ.get("DEMO_LOCK_GLOBAL_SETTINGS", "").strip().lower() in ("1", "true", "yes", "on")


def client_ip(request: Any) -> str:
    """Extract client IP, trusting right-most non-private X-Forwarded-For hop behind a local/proxy hop."""
    cli = getattr(request, "client", None)
    host = str(getattr(cli, "host", "") or "").strip()
    if host and host != "testclient" and not is_private_ip(host):
        return host
    fwd = request.headers.get("x-forwarded-for", "") if hasattr(request, "headers") else ""
    if fwd:
        hops = [h.strip() for h in fwd.split(",") if h.strip()]
        for hop in reversed(hops):
            if not is_private_ip(hop):
                return hop
        if hops:
            return hops[-1]
    return host or "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe 60-second sliding-window per-IP rate limiter (default 60 RPM, 0 disables)."""

    _MAX_BUCKETS = 4096

    def __init__(self, rpm: Optional[int] = None, window_seconds: float = 60.0):
        self._explicit_rpm = rpm
        self.window_seconds = window_seconds
        self._buckets: "OrderedDict[tuple[str, str], deque[float]]" = OrderedDict()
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
            if key not in self._buckets:
                while len(self._buckets) >= self._MAX_BUCKETS:
                    self._buckets.popitem(last=False)
                dq: deque[float] = deque()
                self._buckets[key] = dq
            else:
                self._buckets.move_to_end(key)
                dq = self._buckets[key]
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
    """Detect PNG, JPEG, WEBP, or GIF MIME type from magic bytes."""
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
    """Downscale oversized images (>max_dim or >500 KB) to JPEG on a best-effort basis."""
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
