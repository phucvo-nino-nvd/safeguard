from __future__ import annotations

import json

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import tool

import roles.investigator.main as ig
from common.config import Config
from common.schema import TransactionFacts
from common.store.main import SessionStore

SCAM = "Người bán: Máy còn mới 99%, giá 8 triệu. Chuyển cọc trước 2 triệu qua STK 0123456789, mình ở xa nên không gặp được."


class FakeLLM(BaseChatModel):
    script: list = []
    verdict: dict = {}
    seen: list = []
    judged: list = []

    @property
    def _llm_type(self) -> str:
        return "fake"

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        self.seen.append(list(messages))
        msg = self.script.pop(0) if self.script else AIMessage(content="xong")
        return ChatResult(generations=[ChatGeneration(message=msg)])

    def bind_tools(self, tools, **kw):
        return self

    def with_structured_output(self, schema, **kw):
        def run(msgs):
            self.judged.append(list(msgs))
            return dict(self.verdict)
        return RunnableLambda(run)


calls: list[tuple[str, dict]] = []


@tool(description="Check a bank account against scam reports.")
def check_bank_account(account: str) -> dict:
    calls.append(("check_bank_account", {"account": account}))
    return {"status": "hit", "detail": "reported 3 times", "account": account}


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
    st.add_facts(sid, ids, TransactionFacts(based_on=ids).model_dump_json(), "m")
    return cfg, st, sid


def _reason(quote, eid="e1"):
    return {"text": "lý do", "quote": quote, "evidence_id": eid}


def _no_rules(monkeypatch, findings=()):
    class R:
        def __init__(self, fid, sev):
            self.finding_id, self.severity, self.title, self.where = fid, sev, fid, []

    class A:
        reasons = [R(f, s) for f, s in findings]

    monkeypatch.setattr(ig, "assess_case", lambda store, sid, cfg: A())


def test_verify_drops_ungrounded_and_downgrades():
    cfg = Config()
    ev = {"e1": SCAM}
    out = ig.verify({"verdict": "HIGH_RISK", "score": 80, "reasons": [_reason("chuyển ngay 5 triệu")]}, ev, [], [], cfg)
    assert out["verdict"] == "VERIFICATION_REQUIRED" and out["score"] <= 24
    assert out["reasons"][0]["grounded"] is False
    assert any("no grounded reason" in f for f in out["floors_applied"])

    kept = ig.verify({"verdict": "HIGH_RISK", "score": 80,
                      "reasons": [_reason("mình ở xa NEN KHONG gap duoc"), _reason("bịa", "e9")]}, ev, [], [], cfg)
    assert kept["verdict"] == "HIGH_RISK" and kept["score"] == 80
    assert [r["grounded"] for r in kept["reasons"]] == [True, False]


def test_verify_floors_and_no_evidence():
    cfg = Config()
    ev = {"e1": SCAM}
    crit = ig.verify({"verdict": "LOW_RISK", "score": 3, "reasons": []}, ev,
                     [{"id": "TXN_OTP_REQUEST", "severity": "critical"}], [], cfg)
    assert (crit["verdict"], crit["score"]) == ("HIGH_RISK", 60)
    assert crit["rule_findings"] == ["TXN_OTP_REQUEST"]

    hit = ig.verify({"verdict": "LOW_RISK", "score": 5, "reasons": []}, ev, [],
                    [("check_bank_account", {"status": "hit"}), ("web_search", {"status": "hit"})], cfg)
    assert (hit["verdict"], hit["score"]) == ("SUSPICIOUS", 25)
    assert len(hit["floors_applied"]) == 1

    empty = ig.verify({"verdict": "LOW_RISK", "score": 0, "reasons": []}, {}, [], [], cfg)
    assert empty["verdict"] == "VERIFICATION_REQUIRED"

    clean = ig.verify({"verdict": "LOW_RISK", "score": 4, "reasons": []}, ev, [], [], cfg)
    assert (clean["verdict"], clean["score"], clean["floors_applied"]) == ("LOW_RISK", 4, [])


def test_tool_routing_and_masking(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    calls.clear()
    llm = FakeLLM(script=[AIMessage(content="", tool_calls=[
        {"name": "check_bank_account", "args": {"account": "[NUMBER_1]"}, "id": "c1"}])],
        verdict={"verdict": "SUSPICIOUS", "score": 40, "reasons": [_reason("STK [NUMBER_1]")]})
    graph = ig.build_graph(cfg, TOOLS, llm)
    nodes = set(graph.get_graph().nodes)
    assert {"load_case", "rule_signals", "agent", "verify", "check_bank_account", "web_search"} <= nodes

    seen_nodes = [k for chunk in graph.stream({"session_id": sid}, context=ig.CaseContext(st)) for k in chunk]
    assert seen_nodes == ["load_case", "rule_signals", "agent", "check_bank_account", "agent", "verify"]
    assert calls == [("check_bank_account", {"account": "0123456789"})]
    sent = json.dumps([m.content for m in llm.seen[0]] + [m.content for m in llm.judged[0]], ensure_ascii=False)
    assert "0123456789" not in sent and "[NUMBER_1]" in sent

    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(
        script=[AIMessage(content="", tool_calls=[{"name": "web_search", "args": {"query": "x"}, "id": "c2"}])],
        verdict={"verdict": "SUSPICIOUS", "score": 40, "reasons": [_reason("STK [NUMBER_1]")]}))
    assert out["tools_called"] == ["web_search"]
    assert out["reasons"][0]["quote"] == "STK 0123456789" and out["reasons"][0]["grounded"]


def test_ungrounded_high_risk_downgrades(tmp_path):
    cfg, st, sid = _case(tmp_path)
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(
        verdict={"verdict": "HIGH_RISK", "score": 90, "reasons": [_reason("gửi mã OTP cho mình")]}))
    assert out["verdict"] == "VERIFICATION_REQUIRED" and out["tools_called"] == []
    assert out["reasons"][0]["grounded"] is False


def test_critical_rule_floors_high_risk(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch, [("TXN_PAY_TO_RECEIVE", "critical")])
    llm = FakeLLM(verdict={"verdict": "LOW_RISK", "score": 5, "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert (out["verdict"], out["score"]) == ("HIGH_RISK", 60)
    assert out["rule_findings"] == ["TXN_PAY_TO_RECEIVE"]
    assert "TXN_PAY_TO_RECEIVE" in llm.seen[0][-1].content


def test_tool_rounds_capped(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    cfg.assistant.max_iterations = 2
    _no_rules(monkeypatch)
    loop = [AIMessage(content="", tool_calls=[{"name": "web_search", "args": {"query": str(i)}, "id": f"w{i}"}])
            for i in range(5)]
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(
        script=loop, verdict={"verdict": "LOW_RISK", "score": 2, "reasons": []}))
    assert out["tools_called"] == ["web_search", "web_search"]


def test_memory_persists_across_turns(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    v = {"verdict": "SUSPICIOUS", "score": 40, "reasons": [_reason("mình ở xa nên không gặp được")]}
    ig.judge_case(st, sid, cfg, tools=TOOLS, llm=FakeLLM(script=[AIMessage(content="", tool_calls=[
        {"name": "check_bank_account", "args": {"account": "0123456789"}, "id": "m1"}])], verdict=v))
    second = FakeLLM(verdict={"verdict": "LOW_RISK", "score": 3, "reasons": []})
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=second)
    history = second.seen[0]
    assert any(isinstance(m, ToolMessage) and m.tool_call_id == "m1" for m in history)
    assert sum(isinstance(m, SystemMessage) for m in history) == 1
    assert out["tools_called"] == []
    assert out["verdict"] == "SUSPICIOUS"
    assert any("tool hit check_bank_account" in f for f in out["floors_applied"])


def test_judge_retries_when_reasons_miss_fields(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    _no_rules(monkeypatch)
    llm = FakeLLM(verdict={"verdict": "SUSPICIOUS", "score": 40, "reasons": [_reason("STK 0123456789")]})
    attempts = []

    def flaky(schema, **kw):
        def run(msgs):
            attempts.append(1)
            if len(attempts) == 1:
                schema.model_validate({"verdict": "SUSPICIOUS", "score": 40, "reasons": [{"quote": "x", "evidence_id": "e1"}]})
            return dict(llm.verdict)
        return RunnableLambda(run)

    monkeypatch.setattr(FakeLLM, "with_structured_output", lambda self, schema, **kw: flaky(schema, **kw))
    out = ig.judge_case(st, sid, cfg, tools=TOOLS, llm=llm)
    assert len(attempts) == 2 and out["verdict"] == "SUSPICIOUS"
