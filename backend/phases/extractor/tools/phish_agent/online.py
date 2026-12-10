from __future__ import annotations

import os
from urllib.parse import urlparse

from common.config import Config
from common.runtime import cache_get, cache_set, http_post


def _tavily(query: str, k: int, config: Config) -> list[dict]:
    cached = cache_get(config, "phish_agent_tavily", f"{k}:{query}")
    if isinstance(cached, list):
        return cached
    r = http_post("https://api.tavily.com/search", timeout=config.web_live.request_timeout * 2,
                  headers={"Authorization": f"Bearer {os.environ['TAVILY_API_KEY']}"},
                  json={"query": query, "max_results": k})
    r.raise_for_status()
    items = [{"title": x.get("title") or "", "snippet": x.get("content") or "", "url": x.get("url") or ""}
             for x in (r.json().get("results") or [])[:k]]
    cache_set(config, "phish_agent_tavily", f"{k}:{query}", items, ttl_seconds=1800.0)
    return items


def search(query: str, config: Config) -> tuple[list[dict], str]:
    k = config.phish_agent.search_k
    if not query:
        return [], "none"
    if not os.environ.get("TAVILY_API_KEY"):
        raise RuntimeError("PhishAgent needs web search: set TAVILY_API_KEY")
    raw = _tavily(query, k, config)
    return [{"title": x["title"], "snippet": x["snippet"], "domain": urlparse(x["url"]).netloc} for x in raw], "tavily"


def online_knowledge(domain: str, brand: str, config: Config) -> tuple[list[dict], list[dict], str]:
    r_domain, engine = search(domain, config)
    r_brand, _ = search(brand, config)
    return r_domain, r_brand, engine


def format_items(items: list[dict]) -> str:
    return "\n".join(f"{i}. {x['domain']}/{x['title']}/{x['snippet']}" for i, x in enumerate(items, 1))
