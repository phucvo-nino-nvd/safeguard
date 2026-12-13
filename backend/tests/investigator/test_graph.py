from __future__ import annotations

import json

import pytest
from langchain_core.exceptions import ModelAuthenticationError, ModelRateLimitError
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import tool

import phases.investigator.main as ig
from common.config import Config
from common.schema import Check, Fact, ScamSignal, TransactionFacts
from common.store.main import SessionStore

SCAM = "Người bán: Máy còn mới 99%, giá 8 triệu. Chuyển cọc trước 2 triệu qua STK 0123456789, mình ở xa nên không gặp được."


class FakeLLM:
    def __init__(self, script=(), verdict=None, judgments=()):
        self.script = [call for m in script for call in m.tool_calls]
        self.verdict = verdict or {"verdict": "LOW_RISK", "reasons": []}
        self.judgments = list(judgments)
        self.judged = []

    def with_structured_output(self, schema, **kw):
        def run(msgs):
            choosing = isinstance(schema, dict)
            self.judged.append((schema["title"] if choosing else schema.__name__, list(msgs)))
            if choosing and self.script:
                call = self.script.pop(0)
                return {"action": {"name": call["name"], "arguments": call["args"]}}
            j = self.judgments.pop(0) if self.judgments else self.verdict
            return {"action": {"name": "finish", "arguments": j}} if choosing else j
        return RunnableLambda(run)

    def prompts(self) -> list[str]:
        return [m[-1].content for _, m in self.judged]


calls: list[tuple[str, dict]] = []


@tool(description="Check a bank account against scam reports.")
def check_bank_account(account_number: str) -> dict:
    calls.append(("check_bank_account", {"account_number": account_number}))
    return {"status": "hit", "detail": "reported 3 times", "account": account_number}


@tool(description="Search the web.")
def web_search(query: str) -> dict:
    calls.append(("web_search", {"query": query}))
    return {"status": "ok", "detail": "nothing"}


TOOLS = [check_bank_account, web_search]


def _case(tmp_path, texts=(SCAM,)):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    cfg.assistant.agent_memory_path = str(tmp_path / "mem.sqlite")
    cfg.assistant.allow_web_search = False
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    ids = []
    for i, t in enumerate(texts, 1):
        st.add_attachment(sid, f"e{i}", f"f{i}.txt", "text", text=t)
        ids.append(f"e{i}")
    st.add_facts(sid, TransactionFacts(based_on=ids).model_dump_json())
    return cfg, st, sid


def _reason(quote, eid="e1"):
    return {"text": "lý do", "quote": quote, "evidence_id": eid}


def _no_rules(monkeypatch, findings=(), lookups=()):
    class R:
        def __init__(self, fid, sev):
            self.finding_id, self.severity, self.title, self.where = fid, sev, fid, []

    class A:
        reasons = [R(f, s) for f, s in findings]
        checks = list(lookups)
        not_checked = []

    monkeypatch.setattr(ig, "local_assessment", lambda store, sid, cfg: A())


def test_verify_drops_ungrounded_and_downgrades():
    ev = {"e1": SCAM}
    out = ig.verify({"verdict": "HIGH_RISK", "reasons": [_reason("chuyển ngay 5 triệu")]}, ev, [], [])
    assert out["verdict"] == "VERIFICATION_REQUIRED"
    assert out["reasons"][0]["grounded"] is False
    assert any("no grounded reason" in f for f in out["floors_applied"])

    kept = ig.verify({"verdict": "HIGH_RISK", "score": 80,
                      "reasons": [_reason("mình ở xa NEN KHONG gap duoc"), _reason("bịa", "e9")]}, ev, [], [])
    assert kept["verdict"] == "HIGH_RISK"
    assert [r["grounded"] for r in kept["reasons"]] == [True, False]


def test_verify_floors_and_no_evidence():
    ev = {"e1": SCAM}
    crit = ig.verify({"verdict": "LOW_RISK", "reasons": []}, ev,
                     [{"id": "TXN_OTP_REQUEST", "severity": "critical"}], [])
    assert crit["verdict"] == "HIGH_RISK"
    assert crit["rule_findings"] == ["TXN_OTP_REQUEST"]

    hit = ig.verify({"verdict": "LOW_RISK", "reasons": []}, ev, [],
                    [("check_bank_account", {"status": "hit"}), ("web_search", {"status": "hit"})])
    assert hit["verdict"] == "SUSPICIOUS"
    assert len(hit["floors_applied"]) == 1

    empty = ig.verify({"verdict": "LOW_RISK", "reasons": []}, {}, [], [])
    assert empty["verdict"] == "VERIFICATION_REQUIRED"

    clean = ig.verify({"verdict": "LOW_RISK", "reasons": []}, ev, [], [])
    assert (clean["verdict"], clean["floors_applied"]) == ("LOW_RISK", [])


def test_verify_accepts_quotes_from_lookup_results():
    ev = {"e1": SCAM}
    lookups = {"tool_1": "check_bank_account\nstatus: hit\ndetail: STK bị tố lừa đảo 3 lần"}
    verdict = {"verdict": "HIGH_RISK", "reasons": [_reason("bị tố LUA DAO", "tool_1"), _reason("bị công an bắt", "tool_1"),
                                                  _reason("chuyển cọc trước")]}
    out = ig.verify(verdict, ev, [], [], lookups)
    assert out["verdict"] == "HIGH_RISK"
    assert [(r["grounded"], r["source"]) for r in out["reasons"]] == [(True, "lookup"), (False, "lookup"), (True, "case")]
    assert ig.verify(verdict, ev, [], [])["reasons"][0]["grounded"] is False


def test_mistyped_evidence_id_needs_a_unique_literal_quote():
    v = {"verdict": "SUSPICIOUS", "reasons": [_reason("mình ở xa nên không gặp được", "typo")]}
    out = ig.verify(v, {"e1": SCAM}, [], [])
    assert out["verdict"] == "SUSPICIOUS" and out["reasons"][0]["evidence_id"] == "e1"
    assert not ig.verify(v, {"e1": SCAM}, [], [], {"tool_1": SCAM})["reasons"][0]["grounded"]
    assert not ig.verify(v, {"typo": "khác", "e1": SCAM}, [], [])["reasons"][0]["grounded"]
    v["reasons"] = [_reason("tôi ở xa nên không gặp được", "typo")]
    assert ig.verify(v, {"e1": SCAM}, [], [])["verdict"] == "VERIFICATION_REQUIRED"


def test_reasons_can_quote_what_a_tool_returned(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    llm = FakeLLM(script=[_call("check_bank_account", {"account_number": "0123456789"}, "k1")],
                  verdict={"verdict": "HIGH_RISK", "reasons": [_reason("reported 3 times", "tool_1")], "missing": ""})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    judge_prompt = llm.judged[-1][1][-1].content
    assert '<evidence id="tool_1">\ncheck_bank_account\nstatus: hit\ndetail: reported 3 times' in judge_prompt
    assert out["verdict"] == "HIGH_RISK"
    assert out["reasons"][0]["grounded"] and out["reasons"][0]["source"] == "lookup"


def test_risk_detection_lookups_are_in_the_case_and_citable(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, lookups=[Check(target="0123456789", kind="bank_account", check="bank_account_reputation",
                                         status="hit", detail="STK bị tố lừa đảo", evidence_ids=["e1"])])
    llm = FakeLLM(script=[_call("check_transaction", {}, "t")], verdict={"verdict": "HIGH_RISK", "reasons": [_reason("STK bị tố lừa đảo", "tool_check_1")]})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert "tool_check_1" not in llm.prompts()[0]
    plan = llm.prompts()[1]
    assert '<evidence id="tool_check_1">\ntarget: ' in plan and "0123456789" not in plan
    assert "kind: bank_account\ncheck: bank_account_reputation\nstatus: hit\ndetail: STK bị tố lừa đảo\n</evidence>" in plan
    assert out["verdict"] == "HIGH_RISK"
    assert out["reasons"][0]["grounded"] and out["reasons"][0]["source"] == "lookup"


def test_risk_detection_lookup_hit_floors_like_a_tool_hit(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, lookups=[Check(target="0123456789", kind="bank_account", check="bank_account_reputation",
                                          status="hit"),
                                    Check(target="shop.vn", kind="domain", check="blacklist", status="hit")])
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(verdict={"verdict": "LOW_RISK", "reasons": []}))
    assert out["verdict"] == "SUSPICIOUS" and out["tools_called"] == []
    assert out["floors_applied"] == ["tool hit check_bank_account: LOW_RISK -> SUSPICIOUS"]


@pytest.mark.parametrize("link", [False, True])
def test_only_real_links_go_to_url_services(tmp_path, monkeypatch, link):
    from common.tools import url_reputation
    from phases.investigator.tools.risk_detection import threat_intel

    texts = ["Gửi báo giá vào contact@example.com"]
    if link:
        texts.append("Truy cập https://example.com/offer")
    cfg, st, sid = _case(tmp_path, texts)
    cfg.assistant.allow_web_search = True
    cfg.analyzers.web_live = False
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    monkeypatch.setattr(threat_intel, "web_search", lambda *args: [])
    seen = []
    for name in ("safe_browsing", "urlhaus", "virustotal"):
        def lookup(url, *args, name=name):
            seen.append((name, url))
            return ("hit", "1/70 engine") if name == "virustotal" else ("no_match", None)
        monkeypatch.setattr(url_reputation, name, lookup)

    @tool(description="Fetch a page")
    def fetch_page(url: str) -> dict:
        seen.append(("fetch_page", url))
        return {}

    from phases.investigator.tools.main import make_tools
    rep = next(t for t in make_tools(cfg) if t.name == "check_url_reputation")
    llm = FakeLLM(script=[_call("check_url_reputation", {"url": "https://example.com/offer"}, "r")] if link else [_call("fetch_page", {"url": "http://example.com/"}, "f")],
                  verdict={"verdict": "LOW_RISK", "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=[fetch_page, rep], llm=llm)
    assert "tool_check_" not in llm.prompts()[0]
    assert sorted(seen) == ([(name, "https://example.com/offer") for name in ("safe_browsing", "urlhaus", "virustotal")]
                            if link else [])
    assert out["verdict"] == ("SUSPICIOUS" if link else "LOW_RISK")


def test_secondary_lookup_hit_is_visible_but_cannot_force_verdict(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path, texts=("Cho mình hỏi về cửa hàng X",))
    _no_rules(monkeypatch)

    @tool(description="Find pages")
    def search(query: str) -> dict:
        return {"url": "https://other.example/article"}

    @tool(description="Check link")
    def check_url_reputation(url: str) -> dict:
        return {"status": "hit"}

    llm = FakeLLM(script=[_call("search", {"query": "X"}, "s"),
                          _call("check_url_reputation", {"url": "https://other.example/article"}, "r")],
                  verdict={"verdict": "LOW_RISK", "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=[search, check_url_reputation], llm=llm)
    assert out["tools_called"] == ["search", "check_url_reputation"]
    assert "status: hit" in llm.judged[-1][1][-1].content
    assert out["verdict"] == "LOW_RISK" and not out["floors_applied"]


@tool(description="Look a value up in the scam feeds.")
def lookup_threat_intel(kind: str, value: str) -> dict:
    calls.append(("lookup_threat_intel", {"kind": kind, "value": value}))
    return {"status": "no_match"}


def test_lookups_risk_detection_already_ran_are_not_repeated(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, lookups=[
        Check(target="VCB · 0123456789", kind="bank_account", check="bank_account_reputation", status="no_match"),
        Check(target="+84 901 234 567", kind="phone", check="blacklist", status="no_match"),
        Check(target="0912345678", kind="phone", check="blacklist", status="tool_error")])
    asks = [("lookup_threat_intel", {"kind": "bank_account", "value": "0123 456 789"}),
            ("lookup_threat_intel", {"kind": "phone", "value": "0901234567"}),
            ("lookup_threat_intel", {"kind": "phone", "value": "0912345678"}),
            ("web_search", {"query": "0123456789"})]
    plan = AIMessage(content="Tra các số trong vụ việc.",
                     tool_calls=[{"name": n, "args": a, "id": f"d{i}"} for i, (n, a) in enumerate(asks)])
    calls.clear()
    out = ig.judge_case(st, sid, cfg, tools=[*TOOLS, lookup_threat_intel],
                        llm=FakeLLM(script=[_call("check_transaction", {}, "t"), plan], verdict={"verdict": "LOW_RISK", "reasons": []}))
    assert len(calls) == 2 and dict(calls) == dict(asks[2:])
    assert out["tools_called"] == ["check_transaction", "lookup_threat_intel", "web_search"]


def _call(name, args, cid):
    return AIMessage(content="Cần tra tài khoản nhận tiền trước khi kết luận về người bán này.",
                     tool_calls=[{"name": name, "args": args, "id": cid}])


def test_defame_loop_routing_and_masking(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    calls.clear()
    llm = FakeLLM(script=[_call("check_bank_account", {"account_number": "[NUMBER_1]"}, "c1")],
                  verdict={"verdict": "SUSPICIOUS", "reasons": [_reason("STK [NUMBER_1]")], "missing": ""})
    graph = ig.build_graph(cfg, TOOLS, llm)
    seen_nodes = [k for chunk in graph.stream({"session_id": sid}, context=ig.CaseContext(st)) for k in chunk]
    assert seen_nodes == ["load_case", "decide", "run_tool", "decide", "verify"]
    assert calls == [("check_bank_account", {"account_number": "0123456789"})]
    sent = json.dumps([m.content for _, msgs in llm.judged for m in msgs], ensure_ascii=False)
    assert "0123456789" not in sent and "[NUMBER_1]" in sent
    assert len(llm.judged) == 2
    assert "reported 3 times" in llm.prompts()[1]

    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(
        script=[_call("web_search", {"query": "x"}, "c2")],
        verdict={"verdict": "SUSPICIOUS", "reasons": [_reason("STK [NUMBER_1]")], "missing": ""}))
    assert out["tools_called"] == ["web_search"]
    assert out["reasons"][0]["quote"] == "STK 0123456789" and out["reasons"][0]["grounded"]


def test_not_enough_info_plans_another_round(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    llm = FakeLLM(script=[_call("web_search", {"query": "1"}, "w1"), _call("web_search", {"query": "2"}, "w2")],
                  verdict={"verdict": "LOW_RISK", "reasons": [], "missing": ""})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert out["tools_called"] == ["web_search", "web_search"]
    assert "tool_1" in llm.prompts()[1] and "tool_2" in llm.prompts()[2]


def test_no_new_action_goes_straight_to_the_final_verdict(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    llm = FakeLLM(verdict={"verdict": "LOW_RISK", "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert out["tools_called"] == [] and out["verdict"] == "LOW_RISK"
    assert out["action_history"] == [{"name": "finish", "status": "selected"}]
    assert len(llm.judged) == 1 and llm.judged[0][0] == "InvestigationDecision"


def test_classifier_score_reaches_judge_without_forcing_a_verdict(tmp_path):
    cfg, st, sid = _case(tmp_path, texts=("Đừng chia sẻ mã OTP.",))
    st.add_facts(sid, TransactionFacts(based_on=["e1"], scam_model="classifier", scam_signals=[
        ScamSignal(family="bank_otp", probability=0.94)]).model_dump_json())
    llm = FakeLLM(script=[_call("check_transaction", {}, "t")], verdict={"verdict": "LOW_RISK", "reasons": [_reason("Đừng chia sẻ mã OTP")]})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert "94%" not in llm.prompts()[0] and "94%" in llm.prompts()[1]
    assert out["verdict"] == "LOW_RISK"


def test_judge_receives_masked_context_without_an_extra_model_call(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, [("TEST_SIGNAL", "medium")])
    llm = FakeLLM(verdict={"verdict": "LOW_RISK", "reasons": []})
    ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert len(llm.judged) == 1
    prompt = llm.judged[0][1][-1].content
    assert "0123456789" not in prompt
    assert "STK [NUMBER_1]" in prompt and "TEST_SIGNAL" not in prompt


def test_customer_phone_is_not_a_lookup_or_payment_target(tmp_path, monkeypatch):
    text = "Số thuê bao của tôi là 0912 345 678"
    cfg, st, sid = _case(tmp_path, texts=(text,))
    _no_rules(monkeypatch)
    st.add_facts(sid, TransactionFacts(based_on=["e1"], customer_phones=[
        Fact(value="0912345678", quote=text, source="e1")]).model_dump_json())
    asks = [("check_bank_account", {"account_number": "0912345678"}),
            ("lookup_threat_intel", {"kind": "phone", "value": "0912345678"}),
            ("lookup_threat_intel", {"kind": "bank_account", "value": "0912345678"}),
            ("web_search", {"query": "+84 912 345 678 lừa đảo"})]
    plan = AIMessage(content="", tool_calls=[{"id": str(i), "name": n, "args": a} for i,(n,a) in enumerate(asks)])
    calls.clear()
    out = ig.judge_case(st, sid, cfg, tools=[*TOOLS, lookup_threat_intel],
                        llm=FakeLLM(script=[plan], verdict={"verdict": "LOW_RISK", "reasons": []}))
    assert not calls and not out["tools_called"]
    assert not ig._has_target(plan.tool_calls[0], text)
    assert ig._has_target(plan.tool_calls[0], text + "\nSTK nhận tiền: 0912345678")


def test_planner_skips_invented_targets_and_duplicate_calls(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path, texts=("Xem https://shop.example/pay",))
    _no_rules(monkeypatch)
    visited = []

    @tool(description="Read page")
    def fetch_page(url: str) -> dict:
        visited.append(url)
        return {"status": "ok"}

    @tool(description="Analyze raw content")
    def analyze_content(value: str) -> dict:
        visited.append(value)
        return {"status": "ok"}

    urls = ["https://other.example", "https://shop.example/pay", "https://shop.example/pay"]
    plan = AIMessage(content="Giả thuyết chưa có bằng chứng về vụ lừa đảo.", tool_calls=[
        {"name": "fetch_page", "args": {"url": url}, "id": str(i)} for i, url in enumerate(urls)])
    plan.tool_calls.append({"name": "analyze_content", "args": {"value": "Xem https://shop.example/pay"}, "id": "a"})
    llm = FakeLLM(script=[plan], verdict={"verdict": "LOW_RISK", "reasons": []})
    ig.judge_case(st, sid, cfg, tools=[fetch_page, analyze_content], llm=llm)
    assert visited == ["https://shop.example/pay"]
    assert plan.content not in llm.judged[0][1][-1].content


@pytest.mark.parametrize(("name", "args", "present"), [
    ("check_official_domain", {"domain_or_url": "example.org"}, False),
    ("check_official_domain", {"domain_or_url": "test.example.org"}, True),
    ("check_url_reputation", {"url": "https://test.example.org/fake"}, False),
    ("check_bank_account", {"account_number": "0123456789"}, True),
    ("check_bank_account", {"account_number": "0123456799"}, False),
    ("phish_agent", {"url": "https://test.example.org/ok"}, True),
    ("phish_agent", {"url": "https://test.example.org/"}, False),
    ("phish_agent", {"url": "http://test.example.org/ok"}, False),
    ("parse_vietqr", {"payload": "00020112345"}, False),
    ("parse_vietqr", {"payload": "00020123456"}, True),
])
def test_tool_target_must_be_in_evidence(name, args, present):
    sources = "https://test.example.org/ok\nSTK 0123 456 789\n00020123456"
    assert ig._has_target({"name": name, "args": args}, sources) is present


def test_ungrounded_high_risk_downgrades(tmp_path):
    cfg, st, sid = _case(tmp_path)
    llm = FakeLLM(verdict={"verdict": "HIGH_RISK", "reasons": [_reason("gửi mã OTP cho mình")]})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert len(llm.judged) == 1 + cfg.assistant.investigator_max_retries
    assert out["verdict"] == "VERIFICATION_REQUIRED" and out["tools_called"] == []
    assert out["raw_verdict"] == "HIGH_RISK"
    assert out["reasons"][0]["grounded"] is False


def test_retry_bad_citation_without_repeating_tools(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    calls.clear()
    llm = FakeLLM(script=[_call("web_search", {"query": "shop"}, "w1")],
                  judgments=[{"verdict": "HIGH_RISK", "reasons": [_reason("cọc năm triệu")]}],
                  verdict={"verdict": "HIGH_RISK", "reasons": [_reason("Chuyển cọc trước 2 triệu")]})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert calls == [("web_search", {"query": "shop"})]
    assert len(llm.judged) == 3 and "Kiểm tra lại trích dẫn" in llm.judged[2][1][-1].content
    assert out["verdict"] == "HIGH_RISK" and out["reasons"][0]["grounded"]


def test_critical_rule_floors_high_risk(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, [("TXN_PAY_TO_RECEIVE", "critical")])
    llm = FakeLLM(verdict={"verdict": "LOW_RISK", "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert out["verdict"] == "HIGH_RISK"
    assert out["rule_findings"] == ["TXN_PAY_TO_RECEIVE"]
    assert "TXN_PAY_TO_RECEIVE" not in llm.prompts()[0]


def test_iterations_are_capped(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    cfg.assistant.max_iterations = 2
    _no_rules(monkeypatch)
    llm = FakeLLM(script=[_call("web_search", {"query": str(i)}, f"w{i}") for i in range(5)],
                  verdict={"verdict": "LOW_RISK", "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert out["tools_called"] == ["web_search", "web_search"]
    assert [name for name, _ in llm.judged] == ["InvestigationDecision", "InvestigationDecision", "AgentVerdict"]
    assert out["action_history"][-1] == {"name": "finish", "status": "forced", "reason": "iteration_limit"}
    assert "web_search(query)" not in llm.judged[-1][1][0].content


def test_record_persists_and_repeated_actions_are_dropped(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    v = {"verdict": "SUSPICIOUS", "reasons": [_reason("mình ở xa nên không gặp được")], "missing": ""}
    ig.judge_case(st, sid, cfg, tools=TOOLS,
                  llm=FakeLLM(script=[_call("check_bank_account", {"account_number": "0123456789"}, "m1")], verdict=v))
    second = FakeLLM(script=[AIMessage(content="Tra lại tài khoản và tìm thêm trên web.", tool_calls=[
        {"name": "check_bank_account", "args": {"account_number": "0123456789"}, "id": "m2"},
        {"name": "web_search", "args": {"query": "0123456789"}, "id": "m3"}])],
        verdict={"verdict": "LOW_RISK", "reasons": []})
    calls.clear()
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=second)
    assert calls == [("web_search", {"query": "0123456789"})] and out["tools_called"] == ["web_search"]
    assert out["action_history"] == [
        {"name": "check_bank_account", "status": "blocked", "reason": "duplicate"},
        {"name": "web_search", "status": "executed", "evidence_id": "tool_2", "outcome": "ok"},
        {"name": "finish", "status": "selected"},
    ]
    judge_prompt = second.judged[-1][1][-1].content
    assert '<evidence id="tool_1">\ncheck_bank_account' in judge_prompt
    assert '<evidence id="tool_2">\nweb_search' in judge_prompt
    assert "check_bank_account" in second.prompts()[0] and "tool_2" not in second.prompts()[0]
    assert out["verdict"] == "SUSPICIOUS"
    assert any("tool hit check_bank_account" in f for f in out["floors_applied"])


@pytest.mark.parametrize("first_error", ["timeout", "empty_response"])
def test_judge_retries_without_repeating_tools(tmp_path, monkeypatch, first_error):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    calls.clear()
    llm = FakeLLM(script=[_call("web_search", {"query": "shop"}, "w1")],
                  verdict={"verdict": "SUSPICIOUS", "reasons": [_reason("STK 0123456789")], "missing": ""})
    attempts = []

    def flaky(schema, **kw):
        def run(msgs):
            if llm.script:
                llm.script.pop()
                return {"action": {"name": "web_search", "arguments": {"query": "shop"}}}
            attempts.append(1)
            if len(attempts) == 1:
                if first_error == "timeout":
                    raise TimeoutError("model timed out")
                return None
            if len(attempts) == 2:
                return {"action": {"name": "finish", "arguments": {"verdict": "SUSPICIOUS"}}}
            return {"action": {"name": "finish", "arguments": llm.verdict}}
        return RunnableLambda(run)

    monkeypatch.setattr(FakeLLM, "with_structured_output", lambda self, schema, **kw: flaky(schema, **kw))
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert len(attempts) == 3 and out["verdict"] == "SUSPICIOUS"
    assert calls == [("web_search", {"query": "shop"})]


@pytest.mark.parametrize(("retries", "error", "attempts"), [
    (2, ModelRateLimitError, 3),
    (0, ModelRateLimitError, 1),
    (2, ModelAuthenticationError, 1),
])
def test_planner_failure_respects_retry_limit_and_leaves_case_unjudged(tmp_path, monkeypatch, retries, error, attempts):
    cfg, st, sid = _case(tmp_path)
    cfg.assistant.investigator_max_retries = retries
    requests = []

    def fail(messages):
        requests.append(messages)
        raise error("model unavailable")

    monkeypatch.setattr(FakeLLM, "with_structured_output", lambda self, schema, **kw: RunnableLambda(fail))
    steps = ig.case_steps(st, sid, cfg, tools=TOOLS, llm=FakeLLM())
    result = json.loads(ig.drain_steps(steps))
    assert len(requests) == attempts
    assert result["verdict"] is None and result["summary"] == ig.NO_VERDICT
    assert st.get_assessment(sid) is None


def test_activity_stream_reports_completed_nodes_without_model_content(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    try:
        events = list(ig.investigate(st, sid, cfg, tools=TOOLS, llm=FakeLLM()))
        steps = [e for e in events if e.get("stage") == "investigation_step"]
        assert [e["name"] for e in steps] == ["load_case", "decide", "verify"]
        assert all(set(e) == {"type", "stage", "name"} for e in steps)
    finally:
        st.close()


@pytest.mark.parametrize("use_transaction", [False, True])
def test_case_skips_remote_lookups_and_reuses_local_result(tmp_path, monkeypatch, use_transaction):
    from phases.investigator.tools.risk_detection import payment, threat_intel

    cfg, st, sid = _case(tmp_path, texts=("Đã chuyển khoản, cảm ơn.",))
    cfg.assistant.allow_web_search = True
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    def unexpected(*args):
        pytest.fail("a live lookup ran without a request")
    monkeypatch.setattr(payment, "bank_account_reputation", unexpected)
    monkeypatch.setattr(payment, "check_market_price", unexpected)
    monkeypatch.setattr(threat_intel, "web_search", unexpected)
    real = ig.local_assessment
    script = [_call("check_transaction", {}, "t")] if use_transaction else []
    llm = FakeLLM(script=script)
    runs = []
    def track(*args):
        runs.append(len(llm.judged))
        return real(*args)
    monkeypatch.setattr(ig, "local_assessment", track)
    result = ig.drain_steps(ig.case_steps(st, sid, cfg, llm=llm))
    assert json.loads(result)["agent"]["tools_called"] == (["check_transaction"] if use_transaction else [])
    assert ig.drain_steps(ig.case_steps(st, sid, cfg, llm=llm)) == result
    assert runs == [1] and len(llm.judged) == 1 + int(use_transaction)


def test_already_probed_brand_not_rechecked(tmp_path, monkeypatch):
    from phases.extractor.explore import based_on

    url = "https://example.org/product"
    cfg, st, sid = _case(tmp_path, texts=(url,))
    cfg.assistant.allow_web_search = True
    st.set_exploration(sid, based_on(st, sid), [
        {"id": "node", "kind": "url", "value": url, "root": "e1", "depth": 0,
         "phish": {"status": "hit", "target_brand": "Example"}}])
    _no_rules(monkeypatch)
    @tool(description="Check a brand")
    def phish_agent(url: str) -> dict:
        pytest.fail("duplicate brand check")
    llm = FakeLLM(script=[_call("phish_agent", {"url": url}, "p")])
    result = ig.judge_case(st, sid, cfg, tools=[phish_agent], llm=llm)
    assert "target_brand: Example" in llm.prompts()[0]
    assert not result["tools_called"] and result["verdict"] == "SUSPICIOUS"
    assert result["action_history"][0]["reason"] == "already_checked"


@pytest.mark.parametrize("status", ["not_checked", "tool_error"])
def test_failed_brand_check_is_visible_and_retryable(tmp_path, monkeypatch, status):
    from phases.extractor.explore import based_on

    url = "https://example.org/product"
    cfg, st, sid = _case(tmp_path, texts=(url,))
    cfg.assistant.allow_web_search = True
    st.set_exploration(sid, based_on(st, sid), [
        {"id": "node", "kind": "url", "value": url, "root": "e1", "depth": 0,
         "phish": {"status": status, "detail": "secret exception" if status == "tool_error" else "page unavailable"}}])
    _no_rules(monkeypatch)

    @tool(description="Check a brand")
    def phish_agent(url: str) -> dict:
        return {"status": "ok"}

    llm = FakeLLM(script=[_call("phish_agent", {"url": url}, "p")])
    out = ig.judge_case(st, sid, cfg, tools=[phish_agent], llm=llm)
    assert f"status: {status}" in llm.prompts()[0] and "secret exception" not in llm.prompts()[0]
    assert out["tools_called"] == ["phish_agent"]


def test_tool_list_respects_permissions_and_blocked_arguments_are_private(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path, texts=("https://example.org/",))
    cfg.assistant.allowed_tools = ["web_search", "check_official_domain", "lookup_threat_intel", "check_transaction"]
    _no_rules(monkeypatch)
    llm = FakeLLM(script=[_call("check_official_domain", {"domain_or_url": "unknown.example"}, "bad")])
    out = ig.judge_case(st, sid, cfg, llm=llm)
    system = llm.judged[0][1][0].content
    assert "check_official_domain(domain_or_url)" in system and "check_transaction()" in system
    assert "lookup_threat_intel(value, kind=url|domain|phone|bank_account)" in system
    assert "web_search" not in system and "check_url_reputation" not in system
    assert out["tools_called"] == []
    assert out["action_history"][0] == {
        "name": "check_official_domain", "status": "blocked", "reason": "target_not_allowed"}
    assert "unknown.example" not in json.dumps(out["action_history"])


def test_selected_lookups_are_linked_to_the_original_evidence(tmp_path, monkeypatch):
    from common.tools import url_reputation
    cfg, st, sid = _case(tmp_path, texts=(SCAM, "Xem https://shop.example/pay"))
    cfg.assistant.allow_web_search = True
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    monkeypatch.setattr(url_reputation, "safe_browsing", lambda url: ("hit", "flagged"))
    monkeypatch.setattr(url_reputation, "urlhaus", lambda *args: ("no_match", None))
    monkeypatch.setattr(url_reputation, "virustotal", lambda *args: ("not_checked", None))
    from phases.investigator.tools.main import make_tools
    rep = next(t for t in make_tools(cfg) if t.name == "check_url_reputation")
    llm = FakeLLM(script=[_call("check_bank_account", {"account_number": "0123456789"}, "bank"),
                          _call("check_url_reputation", {"url": "https://shop.example/pay"}, "url")])
    case = json.loads(ig.drain_steps(ig.case_steps(st, sid, cfg, tools=[check_bank_account, rep], llm=llm)))
    hits = {c["check"]: c["evidence_ids"] for c in case["checks"] if c["status"] == "hit"}
    assert hits["bank_account_reputation"] == ["e1"]
    assert hits["safe_browsing"] == ["e2"]
    assert "bank_account_reputation" not in case["not_checked"]
    assert case["verdict"] == "high_risk"


@pytest.mark.parametrize(("name", "args", "allowed"), [
    ("check_url_reputation", {"url": "https://TEST.example.org/ok"}, True),
    ("fetch_page", {"url": "https://test.example.org/ok/"}, False),
    ("fetch_page", {"url": "http://test.example.org/ok"}, False),
    ("check_url_reputation", {"url": "https://shop.example.vn/login"}, True),
    ("check_url_reputation", {"url": "http://shop.example.vn/login"}, True),
    ("check_url_reputation", {"url": "https://shop.example.vn/login/x"}, False),
    ("check_url_reputation", {"url": "http://plain.example.net/"}, True),
    ("phish_agent", {"url": "https://example.org/ok"}, False),
    ("check_official_domain", {"domain_or_url": "example.org"}, True),
    ("lookup_threat_intel", {"kind": "domain", "value": "Example.org"}, True),
    ("check_official_domain", {"domain_or_url": "shop.com.vn"}, True),
    ("check_official_domain", {"domain_or_url": "com.vn"}, False),
    ("check_official_domain", {"domain_or_url": "other.org"}, False),
    ("check_official_domain", {"domain_or_url": "example.io"}, False),
    ("check_url_reputation", {"url": "https://a@mail.example.io"}, False),
    ("check_url_reputation", {"url": "https://12345678/"}, False),
    ("check_url_reputation", {"url": "https://shop"}, False),
    ("check_url_reputation", {"url": "https://test.example.org/ok!"}, False),
    ("check_url_reputation", {"url": "https://ref.example.net"}, False),
])
def test_gate_accepts_equivalent_targets_only(name, args, allowed):
    sources = ("https://test.example.org/ok\nvào shop.example.vn/login nhé\nhttp://plain.example.net\n"
               "https://pay.shop.com.vn/x\nliên hệ a@mail.example.io\nSTK 12345678\nMua shop\n"
               "https://store.example.org/?ref=ref.example.net https://store.example.org/?ref=(ref.example.net)")
    assert ig._may_call({"name": name, "args": args}, sources) is allowed


def test_equivalent_url_hits_count_but_parent_domain_hits_do_not():
    from langchain_core.messages import ToolMessage
    from phases.investigator.verifier import direct_results

    asks = [("u", "check_url_reputation", {"url": "https://SHOP.example.org/"}),
            ("d", "lookup_threat_intel", {"kind": "domain", "value": "example.org"})]
    messages = [AIMessage(content="", tool_calls=[{"id": i, "name": n, "args": a} for i, n, a in asks])]
    messages += [ToolMessage(json.dumps({"status": "hit"}), tool_call_id=i, name=n) for i, n, _ in asks]
    out = direct_results(messages, {"e1": "xem https://shop.example.org và https://login.example.org"}, [])
    assert [(call["name"], ids) for call, _, ids in out] == [("check_url_reputation", ["e1"])]


@pytest.mark.parametrize(("first", "runs"), [
    ({"status": "no_match", "failed": {"virustotal": "tool_error"}}, 2),
    ({"status": "hit", "failed": {"virustotal": "tool_error"}}, 1),
    ({"status": "no_match", "failed": {"virustotal": "not_checked"}}, 1),
    ({"error": "Timeout"}, 2),
])
def test_retry_only_after_recoverable_failure(tmp_path, monkeypatch, first, runs):
    url = "https://shop.example/pay"
    cfg, st, sid = _case(tmp_path, texts=(f"Xem {url}",))
    _no_rules(monkeypatch)
    seen = []

    @tool(description="Check URL")
    def check_url_reputation(url: str) -> dict:
        seen.append(url)
        return {**first, "failed": {**first.get("failed", {}), "query": "private"}} if "failed" in first else first

    asks = [url, "https://SHOP.example/pay", url]
    llm = FakeLLM(script=[_call("check_url_reputation", {"url": u}, f"c{i}") for i, u in enumerate(asks)])
    out = ig.judge_case(st, sid, cfg, tools=[check_url_reputation], llm=llm)
    assert len(seen) == runs
    assert out["action_history"][runs] == {"name": "check_url_reputation", "status": "blocked", "reason": "duplicate"}
    assert "private" not in json.dumps(out["action_history"])


def test_failed_lookup_retries_once_and_history_is_visible(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    results = iter([{"error": "ReadTimeout 0912345678"}, {"status": "ok", "results": []}])

    @tool(description="Search the web.")
    def web_search(query: str) -> dict:
        return next(results)

    llm = FakeLLM(script=[_call("web_search", {"query": "shop"}, "w0"), _call("web_search", {"query": "shop"}, "w1"),
                          _call("web_search", {"query": " Shop "}, "w2")])
    out = ig.judge_case(st, sid, cfg, tools=[web_search], llm=llm)
    assert out["tools_called"] == ["web_search", "web_search"]
    assert out["action_history"] == [
        {"name": "web_search", "status": "executed", "evidence_id": "tool_1", "outcome": "tool_error", "error": "timeout"},
        {"name": "web_search", "status": "executed", "evidence_id": "tool_2", "outcome": "ok"},
        {"name": "web_search", "status": "blocked", "reason": "duplicate"},
        {"name": "finish", "status": "selected"},
    ]
    assert '- web_search {"query": "shop"} → tool_error, kết quả ở tool_1' in llm.prompts()[1]
    assert "bị chặn vì đã yêu cầu cùng phép tra" in llm.prompts()[3]
    assert "0912345678" not in json.dumps(out["action_history"])
