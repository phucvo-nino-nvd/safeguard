from __future__ import annotations

import os

from common.config import Config
from phases.extractor.tools.phish_agent.agent import run
from phases.extractor.tools.phish_agent.capture import capture
from phases.extractor.tools.phish_agent.preprocess import Webpage


def detect(page: Webpage, config: Config) -> dict:
    try:
        out = run(page, config)
    except Exception as exc:  # noqa: BLE001
        return {"status": "tool_error", "detail": f"{type(exc).__name__}: {exc}"[:300]}
    return {"status": "hit" if out["phishing"] else "ok", **out}


def detect_url(url: str, config: Config) -> dict:
    if not config.phish_agent.enabled:
        return {"status": "not_checked", "detail": "PhishAgent đang tắt"}
    if not (config.assistant.allow_network and config.assistant.allow_web_fetch and config.assistant.allow_web_search):
        return {"status": "not_checked", "detail": "tìm web đang tắt"}
    if not os.environ.get("TAVILY_API_KEY"):
        return {"status": "not_checked", "detail": "PhishAgent cần tìm web (TAVILY_API_KEY)"}
    page = capture(url, config)
    if page is None:
        return {"status": "not_checked", "detail": "không mở được trang bằng trình duyệt"}
    return detect(page, config)
