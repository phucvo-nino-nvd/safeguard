from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

from common.config import Config
from common.tools.web_live import WebLiveAnalyzer
from phases.extractor.tools.phish_agent.preprocess import Webpage


def _public(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme in ("data", "blob", "about"):
        return True
    return parts.scheme in ("http", "https") and bool(parts.hostname) and \
        WebLiveAnalyzer()._safe_resolve(parts.hostname) is not None


def capture(url: str, config: Config) -> Optional[Webpage]:
    if not _public(url):
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    pc = config.phish_agent
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": pc.viewport_width, "height": pc.viewport_height})
                page.route("**/*", lambda route: route.continue_() if _public(route.request.url) else route.abort())
                page.goto(url, timeout=pc.page_timeout_ms, wait_until="load")
                return Webpage(url=page.url, html=page.content(), screenshot=page.screenshot())
            finally:
                browser.close()
    except Exception:  # noqa: BLE001
        return None
