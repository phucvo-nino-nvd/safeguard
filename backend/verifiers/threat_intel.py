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

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from backend.core.config import ROOT, Config
from backend.core.domains import domain_of_email, is_ip, is_private_ip, registered_domain
from backend.core.logging import get_logger

log = get_logger("threat_intel")

_REPO_ROOT = ROOT  # backend/core (data/ lives there)


def _resolve(path: str | Path) -> Path:
    p = Path(path)
    return p if p.is_absolute() else _REPO_ROOT / p


# Free, no-key feeds. URLs are best-effort; a fetch failure degrades gracefully.
_FEED_URLS = {
    "openphish": "https://openphish.com/feed.txt",
    "phishing_database": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
    "phishunt": "https://phishunt.io/feed.txt",
    "phishstats": "https://phishstats.info/phish_score.csv",
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",  # allowlist base (zip of CSV)
}


class ThreatIntelStore:
    """Local SQLite reputation store with offline-first bootstrap + optional live sync."""

    def __init__(self, config: Config):
        self.config = config
        self.tcfg = config.threat_intel
        self.db_path = _resolve(self.tcfg.db_path)
        self.snapshot_path = _resolve(self.tcfg.snapshot_path)
        self._conn: Optional[sqlite3.Connection] = None

    # -- lifecycle -----------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path))
            self._ensure_schema(self._conn)
            if self._is_empty(self._conn):
                self._load_snapshot(self._conn)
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
                kind  TEXT NOT NULL,          -- 'url' | 'domain' | 'ip'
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

    def _load_snapshot(self, conn: sqlite3.Connection) -> int:
        if not self.snapshot_path.is_file():
            log.info("no embedded snapshot at %s", self.snapshot_path)
            return 0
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
                rows.append((value.lower(), rec.get("kind", "domain"),
                             rec.get("verdict", "malicious"), rec.get("source", "bootstrap"), now))
            except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
                continue
        conn.executemany(
            "INSERT OR REPLACE INTO indicators(value,kind,verdict,source,added) VALUES (?,?,?,?,?)", rows)
        conn.commit()
        log.info("bootstrapped %d indicators from snapshot", len(rows))
        return len(rows)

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
        return self._verdict_from_rows(rows, kind="domain")

    def lookup_url(self, url: Optional[str]) -> dict:
        if not url:
            return _rep("unknown")
        conn = self.connect()
        rows = conn.execute(
            "SELECT verdict, source FROM indicators WHERE kind='url' AND value=?", (url.lower(),)).fetchall()
        res = self._verdict_from_rows(rows, kind="url")
        if res["reputation"] in ("unknown", "clean"):
            # fall back to the URL's domain reputation
            from urllib.parse import urlsplit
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
        return self._verdict_from_rows(rows, kind="ip")

    @staticmethod
    def _verdict_from_rows(rows: list, kind: str) -> dict:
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
    def sync(self, feeds: Optional[Iterable[str]] = None) -> dict:
        """Download the configured free/no-key feeds into the local DB. Best-effort."""
        try:
            import requests
        except ImportError:
            return {"error": "requests not installed"}
        feeds = list(feeds or self.tcfg.feeds)
        conn = self.connect()
        results: dict[str, object] = {}
        headers = {"User-Agent": self.tcfg.user_agent}
        for name in feeds:
            url = _FEED_URLS.get(name)
            if not url:
                results[name] = "unknown feed"
                continue
            try:
                resp = requests.get(url, timeout=self.tcfg.sync_timeout, headers=headers)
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
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_sync',?)", (_now(),))
        conn.commit()
        return results

    def _parse_feed(self, name: str, resp) -> Iterable[tuple]:
        now = _now()
        text = resp.text if name != "tranco" else ""
        if name in ("openphish", "phishunt", "phishing_database"):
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
            import csv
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
    def _tranco_domains(resp, limit: int = 100_000) -> Iterable[str]:
        import io
        import zipfile
        try:
            zf = zipfile.ZipFile(io.BytesIO(resp.content))
            name = zf.namelist()[0]
            with zf.open(name) as fh:
                for i, raw in enumerate(fh):
                    if i >= limit:
                        break
                    parts = raw.decode("utf-8", "ignore").strip().split(",")
                    if len(parts) >= 2:
                        yield parts[1].lower()
        except Exception:  # noqa: BLE001
            return

    # -- optional keyed live lookups (OFF by default) ------------------------
    def live_url_reputation(self, url: str) -> Optional[dict]:
        """Query keyed APIs if enabled + key present. Returns None when nothing ran."""
        try:
            import requests
        except ImportError:
            return None
        cfg = self.tcfg
        if cfg.enable_urlhaus and self.config.urlhaus_key():
            try:
                r = requests.post("https://urlhaus-api.abuse.ch/v1/url/",
                                  data={"url": url}, timeout=cfg.sync_timeout,
                                  headers={"Auth-Key": self.config.urlhaus_key(),
                                           "User-Agent": cfg.user_agent})
                j = r.json()
                if j.get("query_status") == "ok":
                    return _rep("malicious", sources=["urlhaus"],
                                detail=f"URLhaus: {j.get('threat', 'listed')}")
            except Exception:  # noqa: BLE001
                pass
        if cfg.enable_virustotal and self.config.virustotal_key():
            try:
                import base64
                uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
                r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}",
                                 headers={"x-apikey": self.config.virustotal_key(),
                                          "User-Agent": cfg.user_agent}, timeout=cfg.sync_timeout)
                if r.status_code == 200:
                    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
                    mal = stats.get("malicious", 0) + stats.get("suspicious", 0)
                    if mal:
                        return _rep("malicious", sources=["virustotal"],
                                    detail=f"VirusTotal: {mal} engines flagged it")
                    return _rep("clean", sources=["virustotal"])
            except Exception:  # noqa: BLE001
                pass
        return None

    def geoip(self, ip: str) -> Optional[dict]:
        """Keyless IP geolocation (ip-api / freeipapi / ipwho.is). None if all fail/offline."""
        if not ip or is_private_ip(ip) or not is_ip(ip):
            return None
        try:
            import requests
        except ImportError:
            return None
        endpoints = {
            "ip-api.com": f"http://ip-api.com/json/{ip}",
            "freeipapi.com": f"https://freeipapi.com/api/json/{ip}",
            "ipwho.is": f"https://ipwho.is/{ip}",
        }
        for provider in self.tcfg.geoip_providers:
            url = endpoints.get(provider)
            if not url:
                continue
            try:
                r = requests.get(url, timeout=self.tcfg.sync_timeout,
                                 headers={"User-Agent": self.tcfg.user_agent})
                j = r.json()
                country = j.get("country") or j.get("countryName") or j.get("country_name")
                if country:
                    return {"provider": provider, "country": country,
                            "asn": j.get("as") or j.get("asn") or j.get("connection", {}).get("isp"),
                            "city": j.get("city")}
            except Exception:  # noqa: BLE001
                continue
        return None


def _host(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url).hostname or "").lower()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rep(reputation: str, sources: Optional[list] = None, detail: Optional[str] = None) -> dict:
    return {"reputation": reputation, "sources": sources or [], "detail": detail}
