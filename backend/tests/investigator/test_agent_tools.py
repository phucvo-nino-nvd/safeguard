from __future__ import annotations

import pytest
from langchain_core.tools import BaseTool

from common.config import Config
from tests.vietqr_builder import build_vietqr
from phases.investigator.tools.main import REGISTRY, TOOL_NAMES, call_tool, make_tools

NEW = ("phish_agent", "check_url_reputation", "expand_short_link", "check_official_domain", "lookup_threat_intel",
       "check_bank_account", "check_market_price", "parse_vietqr", "find_place")


def _cfg(tmp_path, **over) -> Config:
    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    cfg.assistant.allowed_tools = list(TOOL_NAMES)
    cfg.assistant.allow_web_search = True
    for k, v in over.items():
        setattr(cfg.assistant, k, v)
    return cfg


def _tool(cfg, name):
    return next(t for t in make_tools(cfg) if t.name == name)


def test_tool_names_and_make_tools(tmp_path):
    assert TOOL_NAMES == ("analyze_content", "fetch_page", "web_search", *NEW)
    assert set(TOOL_NAMES) == set(REGISTRY)
    tools = make_tools(_cfg(tmp_path))
    assert all(isinstance(t, BaseTool) for t in tools)
    assert tuple(t.name for t in tools) == TOOL_NAMES


def test_make_tools_omits_disallowed_or_unpermitted(tmp_path):
    names = [t.name for t in make_tools(_cfg(tmp_path, allowed_tools=["parse_vietqr", "find_place"]))]
    assert names == ["parse_vietqr", "find_place"]
    offline = [t.name for t in make_tools(_cfg(tmp_path, allow_web_search=False))]
    assert offline == ["analyze_content", "check_official_domain", "lookup_threat_intel",
                       "check_bank_account", "parse_vietqr"]
    assert "denied" in call_tool("check_url_reputation", {"url": "http://x.vn"}, _cfg(tmp_path, allow_web_search=False))["error"]


def test_url_reputation_aggregates_hit(tmp_path, monkeypatch):
    import common.tools.url_reputation as url_reputation

    monkeypatch.setattr(url_reputation, "safe_browsing", lambda url: ("no_match", None))
    monkeypatch.setattr(url_reputation, "urlhaus", lambda url, host: ("hit", "link phát tán mã độc"))
    monkeypatch.setattr(url_reputation, "virustotal", lambda url, domain: ("not_checked", "thiếu VIRUSTOTAL_API_KEY"))
    out = _tool(_cfg(tmp_path), "check_url_reputation").invoke({"url": "http://evil.example/login"})
    assert out["status"] == "hit"
    assert out["sources"]["urlhaus"]["status"] == "hit"
    assert out["detail"] == "urlhaus: link phát tán mã độc"
    assert out["failed"] == {"virustotal": "not_checked"}


def test_url_reputation_reports_failed_source(tmp_path, monkeypatch):
    import common.tools.url_reputation as url_reputation

    monkeypatch.setattr(url_reputation, "safe_browsing", lambda url: ("no_match", None))
    monkeypatch.setattr(url_reputation, "urlhaus", lambda url, host: ("no_match", None))
    monkeypatch.setattr(url_reputation, "virustotal", lambda url, domain: ("tool_error", "RequestException"))
    out = _tool(_cfg(tmp_path), "check_url_reputation").invoke({"url": "http://evil.example/login"})
    assert out["status"] == "no_match" and out["failed"] == {"virustotal": "tool_error"}


@pytest.mark.parametrize(("cached", "expected"), [
    (("hit", "1/92 engine"), ("no_match", "1/92 engine báo xấu, dưới ngưỡng 3")),
    (("hit", "3/92 engine"), ("hit", "3/92 engine")),
    (("no_match", "0/92 engine"), ("no_match", "0/92 engine")),
])
def test_virustotal_needs_several_engines_even_from_cache(monkeypatch, cached, expected):
    import common.tools.url_reputation as url_reputation

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    monkeypatch.setattr(url_reputation, "cached_lookup", lambda source, key, fn: cached)
    assert url_reputation.virustotal("http://evil.example/login", "evil.example") == expected


def test_web_search_failure_is_not_an_empty_result(tmp_path, monkeypatch):
    import common.tools.websearch as websearch

    cfg = _cfg(tmp_path, web_search_provider="searxng", searxng_url="http://search.invalid")
    monkeypatch.setattr(websearch, "_searxng_raw", lambda q, c, n: ([], False))
    assert call_tool("web_search", {"query": "shop"}, cfg)["status"] == "tool_error"
    monkeypatch.setattr(websearch, "_searxng_raw", lambda q, c, n: ([], True))
    assert call_tool("web_search", {"query": "shop"}, cfg) == {"status": "no_match", "results": []}


def test_url_reputation_without_keys_is_not_checked(tmp_path):
    out = _tool(_cfg(tmp_path), "check_url_reputation").invoke({"url": "http://evil.example/login"})
    assert out["status"] == "not_checked"


def test_wrapped_function_raising_returns_tool_error(tmp_path, monkeypatch):
    import common.tools.maps as maps

    def boom(query):
        raise RuntimeError("down")

    monkeypatch.setattr(maps, "place_search", boom)
    out = _tool(_cfg(tmp_path), "find_place").invoke({"query": "Khách sạn A Đà Lạt"})
    assert out["status"] == "tool_error" and out["detail"] == "RuntimeError"


def test_parse_vietqr_decodes_and_flags_tampering(tmp_path):
    payload = build_vietqr("970436", "0123456789", amount_vnd=500000, receiver_name="NGUYEN VAN A")
    tool = _tool(_cfg(tmp_path), "parse_vietqr")
    out = tool.invoke({"payload": payload})
    assert out["status"] == "ok"
    assert (out["bank_bin"], out["account_number"], out["amount_vnd"], out["receiver_name"]) == \
        ("970436", "0123456789", 500000, "NGUYEN VAN A")
    assert tool.invoke({"payload": payload.replace("500000", "900000")})["status"] == "hit"
    assert tool.invoke({"payload": "hello"})["status"] == "no_match"


def test_official_domain_and_threat_intel_offline(tmp_path):
    cfg = _cfg(tmp_path, allow_web_search=False)
    assert _tool(cfg, "check_official_domain").invoke({"domain_or_url": "https://www.paypal.com/x"})["status"] == "ok"
    assert _tool(cfg, "check_official_domain").invoke({"domain_or_url": "paypa1.com"})["status"] == "hit"
    out = _tool(cfg, "lookup_threat_intel").invoke({"value": "000011112222", "kind": "bank_account"})
    assert out["status"] == "hit"


def test_bank_account_offline_then_web(tmp_path, monkeypatch):
    import common.tools.bank_account as bank_account

    off = _tool(_cfg(tmp_path, allow_web_search=False), "check_bank_account")
    assert off.invoke({"account_number": "000011112222", "bank_name": "Vietcombank"})["status"] == "hit"
    clean = off.invoke({"account_number": "777766665555"})
    assert clean["status"] == "no_match" and clean["web_searched"] is False
    monkeypatch.setattr(bank_account, "web_search", lambda q, c: [
        {"title": "Cảnh báo lừa đảo STK 445566778899", "url": "https://checkscam.vn/1", "snippet": "bóc phốt"}])
    out = _tool(_cfg(tmp_path), "check_bank_account").invoke({"account_number": "445566778899"})
    assert out["status"] == "hit" and out["url"] == "https://checkscam.vn/1"


def test_market_price_and_short_link(tmp_path, monkeypatch):
    from common.tools import url_reputation
    import common.tools.market_price as mp

    monkeypatch.setattr(mp, "web_search", lambda q, c: [
        {"title": f"iPhone 14 cũ {i}", "url": f"https://shop{i}.vn", "snippet": "giá 15.000.000đ"} for i in range(3)])
    out = _tool(_cfg(tmp_path), "check_market_price").invoke({"product": "iPhone 14", "asking_price_vnd": 6000000})
    assert out["status"] == "hit" and out["median_vnd"] == 15000000
    monkeypatch.setattr(url_reputation, "expand_shortlink", lambda url, config: ("no_match", "https://real.example/x"))
    out = _tool(_cfg(tmp_path), "expand_short_link").invoke({"url": "https://bit.ly/abc"})
    assert out == {"status": "ok", "detail": None, "final_url": "https://real.example/x"}


def test_url_reputation_skips_host_lookups_for_shorteners(monkeypatch):
    from common.config import Config
    import common.tools.url_reputation as url_reputation
    from phases.investigator.tools.main import call_tool

    seen = {}
    monkeypatch.setattr(url_reputation, "safe_browsing", lambda url: ("no_match", None))
    monkeypatch.setattr(url_reputation, "urlhaus", lambda url, host: seen.setdefault("urlhaus", host) and ("hit", "host") or ("no_match", None))
    monkeypatch.setattr(url_reputation, "virustotal", lambda url, domain: seen.setdefault("vt", domain) and ("hit", "host") or ("no_match", None))
    assert call_tool("check_url_reputation", {"url": "https://bit.ly/abc"}, Config())["status"] == "no_match"
    assert seen == {"urlhaus": "", "vt": ""}
