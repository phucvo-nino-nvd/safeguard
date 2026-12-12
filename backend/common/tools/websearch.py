from __future__ import annotations

import os
import re
import socket
from html import unescape
from typing import Optional
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from common.runtime import cache_get, cache_set, http_get
from common.config import Config
from common.domains import is_ip, is_private_ip


_RESULT_A_RE = re.compile(r'result__a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
_SNIPPET_RE = re.compile(r'result__snippet[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def web_search(query: str, config: Config, *, limit: int | None = None, strict: bool = False) -> list[dict]:
    ac = config.assistant
    q_norm = " ".join((query or "").split())
    limit = ac.max_search_results if limit is None else limit
    if not q_norm:
        return []
    cache_key = f"{ac.web_search_provider}:{ac.searxng_url}:{limit}:{q_norm.lower()}"
    cached = cache_get(config, "web_search", cache_key)
    if isinstance(cached, list):
        return cached[:limit]
    if ac.web_search_provider == "searxng":
        results, ok = _searxng_raw(q_norm, config, limit)
    else:
        results, ok = _duckduckgo_raw(q_norm, config, limit)
    if not ok and strict:
        raise RuntimeError(f"{ac.web_search_provider} search unavailable")
    if ok:
        ttl = 1800.0 if results else 180.0
        cache_set(config, "web_search", cache_key, results, ttl_seconds=ttl)
    return results[:limit]


def _searxng_host_allowed(host: Optional[str]) -> bool:
    if os.environ.get("SCOP3_ALLOW_LOCAL_SEARXNG"):
        return True
    if not host:
        return False
    if is_ip(host):
        return not is_private_ip(host)
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:  # noqa: BLE001 — unresolvable -> refuse
        return False
    return bool(infos) and not any(is_private_ip(i[4][0]) for i in infos)


def _searxng_raw(query: str, config: Config, limit: int) -> tuple[list[dict], bool]:
    base = config.assistant.searxng_url.rstrip("/")
    try:
        parsed = urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
            return [], False
        # Only the exact operator-configured endpoint may bypass private-host filtering.
        if base != os.getenv("SEARXNG_URL", "").rstrip("/") and not _searxng_host_allowed(parsed.hostname):
            return [], False
        url = f"{base}/search?{urlencode({'q': query, 'format': 'json'})}"
        r = http_get(url, timeout=config.web_live.request_timeout, allow_redirects=False,
                     headers={"User-Agent": config.web_live.user_agent})
        r.raise_for_status()
        payload = r.json()
        results = payload["results"]
        if not isinstance(results, list) or (not results and payload.get("unresponsive_engines")):
            return [], False
        return [{"title": i.get("title") or "", "url": i["url"], "snippet": i.get("content") or ""}
                for i in results[:limit]], True
    except Exception:  # noqa: BLE001
        return [], False


def _duckduckgo_raw(query: str, config: Config, limit: int) -> tuple[list[dict], bool]:
    from common.tools.web_live import WebLiveAnalyzer
    url = f"https://html.duckduckgo.com/html/?{urlencode({'q': query})}"
    _final, html, error = WebLiveAnalyzer()._safe_fetch(url, config.web_live)
    if error or not html:
        return [], False
    titles = _RESULT_A_RE.findall(html)
    snippets = _SNIPPET_RE.findall(html)
    out: list[dict] = []
    for i, (href, title_html) in enumerate(titles):
        real = _unwrap(href)
        if not real:
            continue
        snippet = _strip(snippets[i]) if i < len(snippets) else ""
        out.append({"title": _strip(title_html), "url": real, "snippet": snippet})
        if len(out) >= limit:
            break
    return out, True


def _unwrap(href: str) -> Optional[str]:
    if "uddg=" in href:
        try:
            normalized = href if "://" in href else ("https:" + href if href.startswith("//") else "https://x" + href)
            u = parse_qs(urlsplit(normalized).query).get("uddg", [None])[0]
            return unquote(u) if u else None
        except Exception:  # noqa: BLE001
            return None
    return href if href.startswith("http") else None


def _strip(fragment: str) -> str:
    return unescape(_TAG_RE.sub("", fragment or "")).strip()
