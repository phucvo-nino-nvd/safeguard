"""Keyless web search for the assistant, to cross-check domains/brands live.

Two providers, no API key: **SearXNG** (a user-configured JSON endpoint, possibly self-hosted)
and **DuckDuckGo HTML**. The public DuckDuckGo fetch goes through Scop3's SSRF-safe fetch
(:meth:`~detectors.analyzers.web_live.WebLiveAnalyzer._safe_fetch` — per-hop private-IP guard, size
cap, no JS). ``searxng_url`` is UI-settable, so the SearXNG fetch refuses any host resolving to a
private/internal address (unless the operator opts in with ``SCOP3_ALLOW_LOCAL_SEARXNG`` for a real
localhost instance) and disables redirects — a settings value cannot be repointed at 127.0.0.1 /
169.254.169.254 / RFC1918 to exfiltrate internal responses.

Never raises — returns ``[]`` on any failure. The ``allow_web_search`` permission is enforced by
the tool layer, not here.
"""

from __future__ import annotations

import os
import re
import socket
from html import unescape
from typing import Optional
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from common.runtime import cache_get, cache_set, http_get
from core.config import Config
from core.domains import is_ip, is_private_ip
from core.logging import get_logger

log = get_logger("llm.websearch")

_RESULT_A_RE = re.compile(r'result__a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
_SNIPPET_RE = re.compile(r'result__snippet[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def web_search(query: str, config: Config) -> list[dict]:
    """Return ``[{title, url, snippet}]`` (best effort, never raises)."""
    ac = config.assistant
    q_norm = " ".join((query or "").split())
    limit = ac.max_search_results
    if not q_norm:
        return []
    cache_key = f"{ac.web_search_provider}:{ac.searxng_url}:{limit}:{q_norm.lower()}"
    cached = cache_get(config, "web_search", cache_key)
    if isinstance(cached, list):
        return cached[:limit]
    if ac.web_search_provider == "searxng" and ac.searxng_url:
        results, ok = _searxng_raw(q_norm, config, limit)
    else:
        results, ok = _duckduckgo_raw(q_norm, config, limit)
    if ok:
        ttl = 1800.0 if results else 180.0
        cache_set(config, "web_search", cache_key, results, ttl_seconds=ttl)
    return results[:limit]


def _searxng_host_allowed(host: Optional[str]) -> bool:
    """Reject a SearXNG endpoint that resolves to a private/internal address (SSRF guard).

    ``searxng_url`` is operator-settable from the UI, so a private host must not be dialed
    unless the operator explicitly opts in via the ``SCOP3_ALLOW_LOCAL_SEARXNG`` env var (for a
    genuine localhost self-hosted instance).
    """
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
    host = urlsplit(base if "://" in base else "http://" + base).hostname
    if not _searxng_host_allowed(host):
        log.warning("searxng host %r blocked (private/internal); set SCOP3_ALLOW_LOCAL_SEARXNG to allow", host)
        return [], False
    url = f"{base}/search?{urlencode({'q': query, 'format': 'json'})}"
    try:
        # allow_redirects=False: a public endpoint must not 30x us onto an internal address.
        r = http_get(url, timeout=config.web_live.request_timeout, allow_redirects=False,
                     headers={"User-Agent": config.web_live.user_agent})
        r.raise_for_status()
        results = r.json().get("results") or []
    except Exception as exc:  # noqa: BLE001
        log.debug("searxng search failed: %s", exc)
        return [], False
    return [{"title": i.get("title", ""), "url": i.get("url", ""), "snippet": i.get("content", "")}
            for i in results[:limit]], True


def _searxng(query: str, config: Config, limit: int) -> list[dict]:
    return _searxng_raw(query, config, limit)[0]


def _duckduckgo_raw(query: str, config: Config, limit: int) -> tuple[list[dict], bool]:
    from detectors.analyzers.web_live import WebLiveAnalyzer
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


def _duckduckgo(query: str, config: Config, limit: int) -> list[dict]:
    return _duckduckgo_raw(query, config, limit)[0]


def _unwrap(href: str) -> Optional[str]:
    """DuckDuckGo wraps results as //duckduckgo.com/l/?uddg=<urlencoded>; unwrap to the real URL."""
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
