import json

import pytest

from common.config import Config
from common.tools.phish_agent import agent as A
from common.tools.phish_agent import offline as O
from common.tools.phish_agent import online as N
from common.tools.phish_agent import preprocess as P
from common.tools.phish_agent.agent import detect
from common.tools.phish_agent.preprocess import Webpage


def _setup(monkeypatch, *, tbe, ibe="Not identifiable", tbc=None, recheck="(1) X\n(2) Yes", results=None, offl=()):
    calls = {"prompts": [], "queries": []}
    tbc = tbc or {}
    results = results or {}

    def ask(config, model, prompt, *, system, image=None):
        calls["prompts"].append((model, system, prompt, image is not None))
        if prompt.startswith("Define targeted brand"):
            return tbe
        if prompt.startswith("Given lists of items"):
            target = prompt.rsplit("mention to the brand “", 1)[1].split("”", 1)[0]
            return "1" if tbc.get(target) else "0"
        if prompt.startswith("(1) Analyze"):
            return recheck
        return ibe

    def search(query, config):
        calls["queries"].append(query)
        return [dict(x) for x in results.get(query, [])]

    monkeypatch.setattr(A, "_ask", ask)
    monkeypatch.setattr(N, "search", search)
    monkeypatch.setattr(O, "retrieve", lambda p_html, logo, config: list(offl))
    monkeypatch.setattr(P, "extract_logo", lambda screenshot, config: None)
    return calls


def _page(url, html="<html><title>Login</title></html>", shot=b"png"):
    return Webpage(url=url, html=html, screenshot=shot)


def test_phish_agent_preserves_public_url_and_routes_screenshot(monkeypatch):
    from types import SimpleNamespace

    cfg = Config()
    cfg.assistant.backend = "openrouter"
    monkeypatch.setenv("OPENROUTER_API_KEY", "test")
    sent = []

    def post(url, **kwargs):
        sent.append(kwargs["json"])
        return SimpleNamespace(raise_for_status=lambda: None,
                               json=lambda: {"choices": [{"message": {"content": "Example"}}]})

    monkeypatch.setattr("common.llm.http_post", post)
    url = "https://shop.example/item/123456789012?ref=brand"
    assert A.text_brand_extractor(url, "Shop", "", cfg) == "Example"
    assert url in sent[0]["messages"][-1]["content"]
    assert sent[0]["model"] == cfg.phish_agent.llm_model
    assert A.image_brand_extractor(b"png", cfg) == "Example"
    assert sent[1]["messages"][-1]["content"][1]["image_url"]["url"] == "data:image/png;base64,cG5n"
    assert sent[1]["model"] == cfg.phish_agent.mllm_model


def test_known_domain_is_benign_at_the_domain_checker(monkeypatch):
    calls = _setup(monkeypatch, tbe="PayPal",
                   results={"www.paypal.com": [{"title": "PayPal", "snippet": "", "domain": "www.paypal.com"}]})
    out = detect(_page("https://www.paypal.com/signin"), Config())
    assert (out["status"], out["decided_by"], out["target_brand"]) == ("ok", "DC", "PayPal")
    assert calls["queries"] == ["www.paypal.com", "PayPal"]


def test_known_brand_on_unknown_domain_is_phishing_at_the_target_brand_checker(monkeypatch):
    _setup(monkeypatch, tbe="PayPal", tbc={"PayPal": True},
           results={"PayPal": [{"title": "PayPal", "snippet": "Pay online", "domain": "www.paypal.com"}]})
    out = detect(_page("https://paypal-verify.top/login"), Config())
    assert (out["status"], out["phishing"], out["decided_by"], out["target_brand"]) == ("hit", True, "TBC", "PayPal")


def test_no_brand_from_text_or_image_is_benign_without_search(monkeypatch):
    calls = _setup(monkeypatch, tbe="Not identifiable", ibe="Not identifiable")
    out = detect(_page("https://blog.example.top"), Config())
    assert (out["phishing"], out["decided_by"], out["target_brand"]) == (False, "MBE", None)
    assert calls["queries"] == []
    assert [p[3] for p in calls["prompts"]] == [False, True]


def test_brand_from_the_image_extractor_skips_the_recheck(monkeypatch):
    calls = _setup(monkeypatch, tbe="Not identifiable", ibe="Facebook", tbc={})
    out = detect(_page("https://fb-help.top"), Config())
    assert (out["phishing"], out["decided_by"]) == (False, "TBC")
    assert not any(p[2].startswith("(1) Analyze") for p in calls["prompts"])


def test_recheck_recovers_the_paper_case_study(monkeypatch):
    html = "<html><head><a>The official webpage of MobrisPremier</a></head><body>WhatsApp Web</body></html>"
    calls = _setup(monkeypatch, tbe="MobrisPremier", tbc={"WhatsApp": True}, recheck="(1) WhatsApp\n(2) No",
                   results={"WhatsApp": [{"title": "WhatsApp", "snippet": "Messaging", "domain": "www.whatsapp.com"}]})
    out = detect(_page("https://ws-9qd.pages.dev", html), Config())
    assert (out["phishing"], out["decided_by"], out["target_brand"]) == (True, "TBC", "WhatsApp")
    assert calls["queries"] == ["ws-9qd.pages.dev", "MobrisPremier", "WhatsApp"]


def test_recheck_with_the_same_brand_is_benign(monkeypatch):
    _setup(monkeypatch, tbe="Acme Shop", recheck="(1) Acme Shop\n(2) Yes")
    out = detect(_page("https://acme-shop.vn"), Config())
    assert (out["phishing"], out["decided_by"]) == (False, "Recheck")


def test_prompts_carry_the_paper_inputs_and_models(monkeypatch):
    entry = O.Entry(O.Brand("PayPal", ["paypal inc."], ["paypal.com"]), None)
    calls = _setup(monkeypatch, tbe="PayPal", tbc={"PayPal": True}, offl=[entry],
                   results={"PayPal": [{"title": "Log in", "snippet": "PayPal account", "domain": "www.paypal.com"}]})
    detect(_page("https://pp-login.top/a", "<html><style>x{}</style><script>evil()</script><p>Sign in</p></html>"),
           Config())
    tbe_model, tbe_system, tbe_prompt, _ = calls["prompts"][0]
    assert tbe_model == "qwen/qwen3-235b-a22b-2507" and tbe_system == A.SYSTEM_PROMPT
    assert "–URL:\n“https://pp-login.top/a”" in tbe_prompt and "“Sign in”" in tbe_prompt
    assert "“PayPal, also known as paypal inc.”" in tbe_prompt and "evil" not in tbe_prompt
    tbc_model, tbc_system, tbc_prompt, _ = calls["prompts"][1]
    assert tbc_system is None and "1. www.paypal.com/Log in/PayPal account" in tbc_prompt
    assert "1. PayPal, also known as paypal inc. - domains: paypal.com" in tbc_prompt


def test_preprocessing_follows_the_paper():
    assert P.process_url("https://Login.Example.com:8443/x?y=1") == "Login.Example.com:8443"
    assert P.process_html("<html><head><style>a{}</style><script>x()</script></head><body><p>Hi</p> <b>there</b></body></html>") == "Hi there"


def test_bkb_merges_the_official_domain_seed_and_grounds_labels(tmp_path):
    bkb = tmp_path / "bkb.jsonl"
    bkb.write_text(json.dumps({"name": "MoMo", "aka": ["ví momo"], "domains": ["momo.vn"], "logos": []}) + "\n")
    cfg = Config()
    cfg.phish_agent.bkb_path = str(bkb)
    assert [b.name for b in O.load_bkb(cfg)] == ["MoMo"]
    cfg.phish_agent.merge_official_domains = True
    brands = O.load_bkb(cfg)
    momo = next(b for b in brands if b.name == "MoMo")
    assert momo.domains == ["momo.vn"] and O.brand_text(momo) == "MoMo, also known as ví momo"
    assert O.ground_label("ví momo", brands) is momo
    assert O.ground_label("nothing-like-this", brands) is None


def test_training_pairs_follow_the_appendix_recipe():
    brands = [O.Brand(f"b{i}") for i in range(200)]
    samples = [{"brand": f"b{i}", "p_html": "x"} for i in range(50)] + [{"brand": "unknown", "p_html": "x"}]
    train, val = O.build_pairs(samples, brands, n_neg=111)
    assert len(train) + len(val) == 100 and len(val) == 10
    assert all(len(negs) == 111 and pos.brand not in [n.brand for n in negs] for _, pos, negs in train)
    assert not {id(s) for s, _, _ in train} & {id(s) for s, _, _ in val}
    dup = [{"brand": "b1", "p_html": "x", "url": f"https://p{i % 10}.top"} for i in range(40)]
    tr, va = O.build_pairs(dup, brands, n_neg=111)
    assert not {s["url"] for s, _, _ in tr} & {s["url"] for s, _, _ in va}
    with pytest.raises(ValueError):
        O.build_pairs(samples, brands[:60], n_neg=111)


def test_brands_sharing_a_name_stay_separate_records(tmp_path):
    bkb = tmp_path / "bkb.jsonl"
    bkb.write_text("\n".join(json.dumps({"name": "Delta", "domains": [d]}) for d in ("delta.com", "deltafaucet.com")))
    cfg = Config()
    cfg.phish_agent.bkb_path = str(bkb)
    brands = O.load_bkb(cfg)
    assert [b.domains for b in brands] == [["delta.com"], ["deltafaucet.com"]]
    assert O.ground_label("Delta", brands) is None


def test_online_results_are_a_union_without_duplicates(monkeypatch):
    item = {"title": "PayPal", "snippet": "Pay", "domain": "www.paypal.com"}
    calls = _setup(monkeypatch, tbe="PayPal", tbc={}, recheck="(1) PayPal\n(2) Yes",
                   results={"paypal-x.top": [item], "PayPal": [item]})
    detect(_page("https://paypal-x.top"), Config())
    tbc_prompt = next(p[2] for p in calls["prompts"] if p[2].startswith("Given lists of items"))
    assert tbc_prompt.count("www.paypal.com/PayPal/Pay") == 1


def test_recheck_without_a_brand_is_benign_by_eq2(monkeypatch):
    calls = _setup(monkeypatch, tbe="MobrisPremier", tbc={"Not identifiable": True},
                   recheck="(1) Not identifiable\n(2) No")
    out = detect(_page("https://ws-9qd.pages.dev"), Config())
    assert calls["queries"] == ["ws-9qd.pages.dev", "MobrisPremier"]
    assert (out["phishing"], out["decided_by"], out["target_brand"]) == (False, "Recheck", "MobrisPremier")


def test_placeholders_inside_page_text_are_not_expanded():
    out = A.TBE_PROMPT.format_map({"url": "u", "processed html": "see {top k brands from offline knowledge base}",
                                   "top k brands from offline knowledge base": "PayPal"})
    assert "“see {top k brands from offline knowledge base}”" in out and out.count("PayPal") == 1


def test_prompt_templates_keep_the_paper_placeholders():
    assert "“{processed html}”" in A.TBE_PROMPT and "“{top k brands from offline knowledge base}”" in A.TBE_PROMPT
    assert "“{brand name old}”" in A.RECHECK_PROMPT and "“{determined target brand}”" in A.TBC_PROMPT


@pytest.mark.parametrize("answer, expected", [("“PayPal”.", "PayPal"), ("Not identifiable", "Not identifiable")])
def test_brand_answers_are_cleaned(answer, expected):
    assert A._brand(answer) == expected


def test_shared_searxng_without_tavily(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from common.config import load_config
    from common.tools import websearch

    monkeypatch.setenv("SEARXNG_URL", "http://127.0.0.1:18888/")
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("SCOP3_ALLOW_LOCAL_SEARXNG", raising=False)
    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "db.sqlite")
    cfg.assistant.allow_web_search = cfg.phish_agent.enabled = True
    url = "https://www.example.com"
    calls = []
    payload = {"results": [{"url": url, "title": "Example"}]}

    def get(endpoint, **kwargs):
        assert not kwargs["allow_redirects"]
        calls.append(endpoint)
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: payload)

    monkeypatch.setattr(websearch, "http_get", get)
    monkeypatch.setattr(A, "capture", lambda *args: _page(url, shot=None))
    monkeypatch.setattr(O, "retrieve", lambda *args: [])
    monkeypatch.setattr(A, "text_brand_extractor", lambda *args: "Example")
    result = A.detect_url(url, cfg)
    assert result["decided_by"] == "DC"
    assert any(step.get("engine") == "searxng" for step in result["trace"])
    assert websearch.web_search("Example", cfg, limit=cfg.phish_agent.search_k)[0]["url"] == url
    assert len(calls) == 2
    payload.update(results=[], unresponsive_engines=[["bing", "timeout"]])
    with pytest.raises(RuntimeError):
        N.search("Offline", cfg)
    cfg.assistant.searxng_url = "http://127.0.0.1:9000"
    with pytest.raises(RuntimeError):
        N.search("Wrong port", cfg)
    assert len(calls) == 3


def test_extractor_and_investigator_share_only_successful_brand_checks(monkeypatch, tmp_path):
    from phases.extractor.explore import _probe_url
    from phases.investigator.tools.main import call_tool

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "session.sqlite")
    cfg.assistant.allow_web_search = True
    cfg.assistant.web_search_provider = "tavily"
    monkeypatch.setenv("TAVILY_API_KEY", "test")
    monkeypatch.setattr("common.tools.web_live.read_page", lambda *args: None)
    calls = []
    url = "https://shop.example/product"
    monkeypatch.setattr(A, "capture", lambda href, c: calls.append(href) or _page(href))
    answers = iter([{"status": "tool_error"}, {"status": "hit", "target_brand": "Shop"}, {"status": "ok"}])
    monkeypatch.setattr(A, "detect", lambda *args: next(answers))
    assert A.detect_url(url, cfg)["status"] == "tool_error"
    probe, _ = _probe_url(url, cfg)
    assert call_tool("phish_agent", {"url": url}, cfg) == probe["phish"] == {"status": "hit", "target_brand": "Shop"}
    assert calls == [url, url]
    cfg.phish_agent.enabled = False
    assert A.detect_url(url, cfg)["status"] == "not_checked"
    cfg.phish_agent.enabled = True
    cfg.phish_agent.top_k += 1
    assert A.detect_url(url, cfg)["status"] == "ok"
    assert len(calls) == 3
