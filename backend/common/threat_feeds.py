"""Offline-first threat intelligence.

The whole point of this module is that Scop3 gives a useful reputation verdict **with zero
API keys and zero network**. It ships an embedded snapshot; on first run (or `scop3 feeds
update`) it syncs free, no-key feeds into a local SQLite database; lookups are then instant,
offline, and rate-limit-free. Keyed APIs (URLhaus, VirusTotal, Safe Browsing, AbuseIPDB) are
strictly optional, OFF by default, and degrade gracefully to "unknown" when the key is absent.

Guiding rule (from v2, preserved): **structure > liveness**. A feed being down or an IOC being
unresolvable never lowers risk — it is reported as ``unknown``/``unresolvable``, never ``clean``.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
import threading
import zipfile
from datetime import datetime, timezone
from typing import Iterable, Optional
from urllib.parse import urlsplit

import requests

from common.runtime import http_get
from core.config import ROOT, Config
from core.domains import is_private_ip, registered_domain
from core.logging import get_logger
from core.textutils import fold_vi

log = get_logger("threat_intel")

SNAPSHOT_SEED_VERSION = "2"

_BANK_ALIASES: dict[str, str] = {
    "vietcombank": "vcb",
    "ngan hang ngoai thuong": "vcb",
    "vcb": "vcb",
    "970436": "vcb",
    "techcombank": "tcb",
    "tcb": "tcb",
    "970407": "tcb",
    "mbbank": "mb",
    "mb bank": "mb",
    "mb": "mb",
    "970422": "mb",
    "bidv": "bidv",
    "970418": "bidv",
    "acb": "acb",
    "970416": "acb",
    "tpbank": "tpb",
    "tpb": "tpb",
    "970423": "tpb",
    "vpbank": "vpb",
    "vpb": "vpb",
    "970432": "vpb",
    "agribank": "agribank",
    "970405": "agribank",
    "vietinbank": "vietinbank",
    "ctg": "vietinbank",
    "970415": "vietinbank",
    "sacombank": "sacombank",
    "stb": "sacombank",
    "970403": "sacombank",
    "vib": "vib",
    "970441": "vib",
    "shb": "shb",
    "970443": "shb",
    "ocb": "ocb",
    "970448": "ocb",
    "msb": "msb",
    "970426": "msb",
    "momo": "momo",
    "zalopay": "zalopay",
}

_BANK_CLEANED_EXACT: dict[str, str] = {
    re.sub(r"[^a-z0-9]", "", k): v for k, v in _BANK_ALIASES.items()
}
_BANK_CLEANED_ORDERED: list[tuple[str, str]] = sorted(
    _BANK_CLEANED_EXACT.items(), key=lambda kv: len(kv[0]), reverse=True
)


def _bank_key(bank: Optional[str]) -> Optional[str]:
    """Normalize a Vietnamese bank name/BIN/short-code into a canonical short key."""
    cleaned = re.sub(r"[^a-z0-9]", "", fold_vi(bank or "")[0].lower())
    if not cleaned:
        return None
    if cleaned in _BANK_CLEANED_EXACT:
        return _BANK_CLEANED_EXACT[cleaned]
    for alias, canonical in _BANK_CLEANED_ORDERED:
        if alias in cleaned:
            return canonical
    return cleaned


def normalize_phone(phone: Optional[str]) -> str:
    """Normalize a phone string: VN +84/84 (11-12 digits) -> leading 0; keep foreign +prefix."""
    raw = (phone or "").strip()
    digits = re.sub(r"\D", "", raw)
    if not digits:
        return ""
    if raw.startswith("+84") or (digits.startswith("84") and len(digits) in (11, 12) and not raw.startswith("0")):
        return "0" + digits[2:]
    if raw.startswith("+"):
        return "+" + digits
    return digits


def normalize_bank_account(account: Optional[str], bank: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Return ``(digits, canonical_bank_key)`` from ``account`` (optionally ``bank:acct``) and ``bank``."""
    if account and ":" in account and not bank:
        bank_part, acct_part = account.split(":", 1)
    else:
        bank_part, acct_part = bank, account
    digits = re.sub(r"\D", "", acct_part or "")
    return digits, _bank_key(bank_part)

# Free, no-key feeds. URLs are best-effort; a fetch failure degrades gracefully.
_FEED_URLS = {
    "openphish": "https://openphish.com/feed.txt",
    "phishing_database": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
    "phishunt": "https://phishunt.io/feed.txt",
    "phishstats": "https://phishstats.info/phish_score.csv",
    "chongluadao": "https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/urls.txt",
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",  # allowlist base (zip of CSV)
}
_TRANCO_LIMIT = 100_000
_INTEL_INIT_LOCK = threading.Lock()
_INITIALIZED_INTEL_DBS: set[str] = set()


def reset_intel_db_init_cache() -> None:
    """Clear cached ThreatIntel DB schema-init paths."""
    with _INTEL_INIT_LOCK:
        _INITIALIZED_INTEL_DBS.clear()


class ThreatIntelStore:
    """Local SQLite reputation store with offline-first bootstrap + optional live sync."""

    def __init__(self, config: Config):
        self.tcfg = config.threat_intel
        self.db_path = ROOT / self.tcfg.db_path
        self.snapshot_path = ROOT / self.tcfg.snapshot_path
        self._conn: Optional[sqlite3.Connection] = None

    # -- lifecycle -----------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            resolved_key = str(self.db_path.resolve())
            with _INTEL_INIT_LOCK:
                needs_init = (
                    resolved_key not in _INITIALIZED_INTEL_DBS
                    or not self.db_path.is_file()
                    or self.db_path.stat().st_size == 0
                )
                conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute("PRAGMA busy_timeout=5000")
                    if needs_init:
                        self._ensure_schema(conn)
                        if self._is_empty(conn) or self._needs_snapshot_upgrade(conn):
                            self._load_snapshot(conn)
                        _INITIALIZED_INTEL_DBS.add(resolved_key)
                except Exception:
                    conn.close()
                    raise
                self._conn = conn
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS indicators (
                value TEXT NOT NULL,
                kind  TEXT NOT NULL,          -- 'url' | 'domain' | 'ip' | 'phone' | 'bank_account'
                verdict TEXT NOT NULL,        -- 'malicious' | 'allow'
                source TEXT NOT NULL,
                added TEXT NOT NULL,
                PRIMARY KEY (value, source)
            );
            CREATE INDEX IF NOT EXISTS idx_ind_value ON indicators(value);
            CREATE INDEX IF NOT EXISTS idx_ind_kind ON indicators(kind);
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
            """
        )
        conn.commit()

    @staticmethod
    def _is_empty(conn: sqlite3.Connection) -> bool:
        return conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0] == 0

    def _needs_snapshot_upgrade(self, conn: sqlite3.Connection) -> bool:
        return self.snapshot_path.is_file() and (
            conn.execute("SELECT value FROM meta WHERE key='snapshot_seed_version'").fetchone() or (None,)
        )[0] != SNAPSHOT_SEED_VERSION

    def _load_snapshot(self, conn: sqlite3.Connection) -> None:
        if not self.snapshot_path.is_file():
            log.info("no embedded snapshot at %s", self.snapshot_path)
            return
        rows = []
        now = _now()
        for line in self.snapshot_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rec = json.loads(line)
                value = rec.get("value")
                if not isinstance(value, str) or not value:
                    continue  # skip a malformed line rather than aborting the whole bootstrap
                kind = rec.get("kind", "domain")
                if kind == "phone":
                    norm = normalize_phone(value)
                    if not norm:
                        continue
                elif kind == "bank_account":
                    digits, bkey = normalize_bank_account(value)
                    if len(digits) < 6:
                        continue
                    norm = f"{bkey}:{digits}" if bkey else digits
                else:
                    norm = value.lower()
                rows.append((norm, kind, rec.get("verdict", "malicious"), rec.get("source", "bootstrap"), now))
            except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
                continue
        conn.executemany(
            "INSERT OR IGNORE INTO indicators(value,kind,verdict,source,added) VALUES (?,?,?,?,?)", rows)
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('snapshot_seed_version', ?)",
                     (SNAPSHOT_SEED_VERSION,))
        conn.commit()
        log.info("bootstrapped %d indicators from snapshot", len(rows))

    # -- lookups (offline) ---------------------------------------------------
    def lookup_domain(self, domain: Optional[str]) -> dict:
        if not domain:
            return _rep("unknown")
        domain = domain.lower().rstrip(".")
        reg = registered_domain(domain) or domain
        conn = self.connect()
        rows = conn.execute(
            "SELECT verdict, source FROM indicators WHERE kind='domain' AND value IN (?,?)",
            (domain, reg)).fetchall()
        return self._verdict_from_rows(rows)

    def lookup_url(self, url: Optional[str]) -> dict:
        if not url:
            return _rep("unknown")
        conn = self.connect()
        rows = conn.execute(
            "SELECT verdict, source FROM indicators WHERE kind='url' AND value=?", (url.lower(),)).fetchall()
        res = self._verdict_from_rows(rows)
        if res["reputation"] in ("unknown", "clean"):
            # fall back to the URL's domain reputation
            host = (urlsplit(url).hostname or "")
            dom = self.lookup_domain(host)
            if dom["reputation"] not in ("unknown", "clean"):
                return dom
        return res

    def lookup_ip(self, ip: Optional[str]) -> dict:
        if not ip:
            return _rep("unknown")
        if is_private_ip(ip):
            return _rep("unresolvable", detail="non-routable (RFC1918/5737/reserved)")
        conn = self.connect()
        rows = conn.execute(
            "SELECT verdict, source FROM indicators WHERE kind='ip' AND value=?", (ip,)).fetchall()
        return self._verdict_from_rows(rows)

    def lookup_phone(self, phone: Optional[str]) -> dict:
        """Look up a normalized phone number in the local threat-intel store."""
        norm = normalize_phone(phone)
        if not norm:
            return _rep("unknown")
        conn = self.connect()
        rows = conn.execute(
            "SELECT verdict, source FROM indicators WHERE kind='phone' AND value=?",
            (norm,),
        ).fetchall()
        return self._verdict_from_rows(rows)

    def lookup_bank_account(self, account: Optional[str], bank: Optional[str] = None) -> dict:
        """Look up a bank account (optionally scoped by bank key) in the local store."""
        digits, bkey = normalize_bank_account(account, bank)
        if len(digits) < 6:
            return _rep("unknown")
        conn = self.connect()
        if bkey:
            rows = conn.execute(
                "SELECT verdict, source FROM indicators WHERE kind='bank_account' AND value IN (?, ?)",
                (digits, f"{bkey}:{digits}"),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT verdict, source FROM indicators WHERE kind='bank_account' AND (value=? OR value LIKE ?)",
                (digits, f"%:{digits}"),
            ).fetchall()
        return self._verdict_from_rows(rows)

    def add_indicator(
        self,
        kind: str,
        value: str,
        *,
        verdict: str = "malicious",
        source: str = "community-report",
        bank: Optional[str] = None,
    ) -> dict:
        """Validate, normalize, and persist an indicator into the local store."""
        if kind not in ("url", "domain", "ip", "phone", "bank_account"):
            raise ValueError(f"invalid kind: {kind}")
        if verdict not in ("malicious", "allow"):
            raise ValueError(f"invalid verdict: {verdict}")
        if kind == "phone":
            norm = normalize_phone(value)
            if len(re.sub(r"\D", "", norm)) < 7:
                raise ValueError("invalid phone number")
        elif kind == "bank_account":
            digits, bkey = normalize_bank_account(value, bank)
            if not (6 <= len(digits) <= 20):
                raise ValueError("invalid bank account number")
            norm = f"{bkey}:{digits}" if bkey else digits
        else:
            norm = (value or "").strip().lower()
            if not norm:
                raise ValueError("empty indicator value")
        conn = self.connect()
        now = _now()
        conn.execute(
            "INSERT OR REPLACE INTO indicators(value,kind,verdict,source,added) VALUES (?,?,?,?,?)",
            (norm, kind, verdict, source, now),
        )
        conn.commit()
        return {"kind": kind, "value": norm, "verdict": verdict, "source": source, "added": now}

    @staticmethod
    def _verdict_from_rows(rows: list) -> dict:
        if not rows:
            return _rep("unknown")
        sources = sorted({r[1] for r in rows})
        verdicts = {r[0] for r in rows}
        if "malicious" in verdicts:
            return _rep("malicious", sources=sources, detail=f"listed in: {', '.join(sources)}")
        if verdicts == {"allow"}:
            return _rep("clean", sources=sources, detail="on allowlist (Tranco / official)")
        return _rep("unknown", sources=sources)

    def stats(self) -> dict:
        conn = self.connect()
        by_kind = dict(conn.execute("SELECT kind, COUNT(*) FROM indicators GROUP BY kind").fetchall())
        total = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        last = conn.execute("SELECT value FROM meta WHERE key='last_sync'").fetchone()
        return {"total": total, "by_kind": by_kind, "last_sync": last[0] if last else None,
                "db_path": str(self.db_path)}

    # -- live sync (opt-in; `scop3 feeds update`) ----------------------------
    def sync(self) -> dict:
        """Download the configured free/no-key feeds into the local DB. Best-effort."""
        conn = self.connect()
        results: dict[str, object] = {}
        headers = {"User-Agent": self.tcfg.user_agent}
        for name in self.tcfg.feeds:
            url = _FEED_URLS.get(name)
            if not url:
                results[name] = "unknown feed"
                continue
            try:
                resp = http_get(url, timeout=self.tcfg.sync_timeout, headers=headers)
                resp.raise_for_status()
                rows = list(self._parse_feed(name, resp))
                conn.executemany(
                    "INSERT OR REPLACE INTO indicators(value,kind,verdict,source,added) VALUES (?,?,?,?,?)",
                    rows)
                conn.commit()
                results[name] = len(rows)
            except Exception as exc:  # noqa: BLE001 — a down feed must not break the sync
                log.warning("feed %s failed: %s", name, exc)
                results[name] = f"error: {type(exc).__name__}"
        conn.execute("DELETE FROM indicators WHERE kind='domain' AND verdict='malicious' AND value IN "
                     "(SELECT value FROM indicators WHERE kind='domain' AND verdict='allow')")
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_sync',?)", (_now(),))
        conn.commit()
        return results

    def _parse_feed(self, name: str, resp) -> Iterable[tuple]:
        now = _now()
        text = resp.text if name != "tranco" else ""
        if name in ("openphish", "phishunt", "phishing_database", "chongluadao"):
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "://" in line:  # a URL
                    yield (line.lower(), "url", "malicious", name, now)
                    dom = registered_domain(_host(line))
                    if dom:
                        yield (dom, "domain", "malicious", name, now)
                elif "." in line:  # a bare domain
                    yield (line.lower(), "domain", "malicious", name, now)
        elif name == "phishstats":
            # Parse as real CSV: phishstats quotes the URL field, which often contains commas —
            # a naive split shatters such URLs and stores a truncated (never-matching) fragment.
            for row in csv.reader(text.splitlines()):
                url = next((p.strip() for p in row if p.strip().startswith("http")), None)
                if not url:
                    continue
                yield (url.lower(), "url", "malicious", name, now)
                dom = registered_domain(_host(url))
                if dom:
                    yield (dom, "domain", "malicious", name, now)
        elif name == "tranco":
            for dom in self._tranco_domains(resp):
                yield (dom, "domain", "allow", "tranco", now)

    @staticmethod
    def _tranco_domains(resp) -> Iterable[str]:
        try:
            zf = zipfile.ZipFile(io.BytesIO(resp.content))
            name = zf.namelist()[0]
            with zf.open(name) as fh:
                for i, raw in enumerate(fh):
                    if i >= _TRANCO_LIMIT:
                        break
                    parts = raw.decode("utf-8", "ignore").strip().split(",")
                    if len(parts) >= 2:
                        yield parts[1].lower()
        except Exception:  # noqa: BLE001
            return



def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rep(reputation: str, sources: Optional[list] = None, detail: Optional[str] = None) -> dict:
    return {"reputation": reputation, "sources": sources or [], "detail": detail}
