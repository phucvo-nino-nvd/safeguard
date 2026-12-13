from __future__ import annotations

import re

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params

_TAG_RE = re.compile(r"<[^>]+>")


def _excerpt(html: str, limit: int = 600) -> str:
    text = _TAG_RE.sub(" ", html or "")
    return " ".join(text.split())[:limit]


def _t_fetch_page(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.tools.web_live import WebLiveAnalyzer, detect_credential_form

    url = (args.get("url") or "").strip()
    final_url, html, error = WebLiveAnalyzer()._safe_fetch(url, config.web_live)
    if error:
        return {"error": error, "url": url}
    return {"final_url": final_url, "bytes": len(html),
            "has_credential_form": detect_credential_form(html), "text_excerpt": _excerpt(html)}


def _t_web_search(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.tools.websearch import web_search

    results = web_search(args.get("query") or "", config, strict=True)
    return {"status": "ok" if results else "no_match", "results": results}


TOOLS = [
    Tool("fetch_page", "allow_web_search",
         "Tải an toàn cấu trúc một trang (không JS, không form, có chặn SSRF). Cần bật tìm kiếm web.",
         params({"url": {"type": "string"}}, ["url"]),
         _t_fetch_page),
    Tool("web_search", "allow_web_search",
         "Tìm trên web để đối chiếu một tên miền/thương hiệu/lời khẳng định. Cần bật tìm kiếm web.",
         params({"query": {"type": "string"}}, ["query"]),
         _t_web_search),
]
