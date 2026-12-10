from __future__ import annotations

import json
import os
from typing import Any

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from pydantic import BaseModel, ValidationError

from roles.guardrail.main import assess_case, rule_steps, transfer_gate
from common.config import ROOT, Config
from common.llm.internet import PROVIDERS
from roles.investigator.context import FINAL_PROMPT, JUDGE_PROMPT
from roles.investigator.schema import AgentVerdict, CaseContext, CaseState
from common.masking import NOTE, Masker
from roles.extractor.main import extract_session, fence_evidence, is_grounded, session_evidence
from common.schema import AgentConclusion, CaseAssessment, CaseVerdict, Fact
from common.store.main import SessionStore


def make_llm(config: Config):
    from langchain_openai import ChatOpenAI

    a = config.assistant
    if a.backend not in PROVIDERS:
        raise ValueError(f"backend '{a.backend}' is not supported in agent verdict mode (use one of {', '.join(PROVIDERS)})")
    base_url, key_env = PROVIDERS[a.backend]
    extra: dict = {"use_responses_api": True} if a.backend == "openai" else {}
    if a.backend == "openrouter":
        extra["extra_body"] = {"provider": {"require_parameters": True, "ignore": ["google-vertex"]}}
    return ChatOpenAI(model=a.model, base_url=base_url, api_key=os.environ.get(key_env), timeout=a.timeout, **extra)


def _map_msg(m: AnyMessage, text, data) -> AnyMessage:
    content = m.content
    if isinstance(content, str):
        content = text(content)
    else:
        content = [{**b, **{k: text(b[k]) for k in ("text", "arguments") if isinstance(b.get(k), str)}}
                   if isinstance(b, dict) else text(b) for b in content]
    update: dict = {"content": content}
    if isinstance(m, AIMessage) and m.tool_calls:
        update["tool_calls"] = [{**c, "args": data(c["args"])} for c in m.tool_calls]
    return m.model_copy(update=update)


def _masked_invoke(runnable, messages: list[AnyMessage]):
    mk = Masker()
    sent = [_map_msg(m, mk.mask, mk.mask_any) for m in messages]
    if mk.values and isinstance(sent[0], SystemMessage):
        sent[0] = sent[0].model_copy(update={"content": sent[0].content + NOTE})
    out = runnable.invoke(sent)
    if isinstance(out, AIMessage):
        return _map_msg(out, mk.unmask, mk.unmask_any)
    return mk.unmask_any(out.model_dump() if isinstance(out, BaseModel) else dict(out))


def _turn(state: CaseState) -> list[AnyMessage]:
    return state["messages"][state.get("turn_start", 0):]


VERDICTS = ("LOW_RISK", "VERIFICATION_REQUIRED", "SUSPICIOUS", "HIGH_RISK")
HIT_TOOLS = {"check_url_reputation", "lookup_threat_intel", "check_bank_account"}


def verify(verdict: dict, evidence: dict[str, str], rule_findings: list[dict],
           tool_results: list[tuple[str, dict]], config: Config) -> dict:
    s = config.scoring
    lo = dict(zip(VERDICTS, (0, int(s.low_risk_threshold), int(s.suspicious_threshold), int(s.likely_phishing_threshold))))
    hi = {v: (lo[VERDICTS[i + 1]] - 1 if i + 1 < len(VERDICTS) else 100) for i, v in enumerate(VERDICTS)}
    v = verdict.get("verdict") if verdict.get("verdict") in VERDICTS else "VERIFICATION_REQUIRED"
    score = max(0, min(100, int(verdict.get("score") or 0)))
    floors: list[str] = []

    reasons = [{"text": r.get("text", ""), "quote": r.get("quote", ""), "evidence_id": r.get("evidence_id", ""),
                "grounded": is_grounded(Fact(value="-", source=r.get("evidence_id", ""), quote=r.get("quote", "")), evidence)}
               for r in verdict.get("reasons") or []]
    dropped = sum(not r["grounded"] for r in reasons)
    if dropped:
        floors.append(f"dropped {dropped} ungrounded reason(s)")

    def raise_to(target: str, why: str) -> None:
        nonlocal v, score
        new_v = max(v, target, key=VERDICTS.index)
        new_score = max(score, lo[target])
        if (new_v, new_score) != (v, score):
            floors.append(f"{why}: {v}/{score} -> {new_v}/{new_score}")
            v, score = new_v, new_score

    if dropped == len(reasons) and v in ("HIGH_RISK", "SUSPICIOUS"):
        new_score = min(score, hi["VERIFICATION_REQUIRED"])
        floors.append(f"no grounded reason: {v}/{score} -> VERIFICATION_REQUIRED/{new_score}")
        v, score = "VERIFICATION_REQUIRED", new_score
    for f in rule_findings:
        if f["severity"] == "critical":
            raise_to("HIGH_RISK", f"critical rule {f['id']}")
    for name, res in tool_results:
        if name in HIT_TOOLS and res.get("status") == "hit":
            raise_to("SUSPICIOUS", f"tool hit {name}")
    if not any((t or "").strip() for t in evidence.values()):
        raise_to("VERIFICATION_REQUIRED", "no evidence text")

    return {"verdict": v, "score": score, "reasons": reasons, "floors_applied": floors,
            "rule_findings": [f["id"] for f in rule_findings]}


def _tool_results(messages: list[AnyMessage]) -> list[tuple[str, dict]]:
    out = []
    for m in messages:
        if isinstance(m, ToolMessage):
            try:
                out.append((m.name, json.loads(m.content)))
            except (TypeError, ValueError):
                continue
    return out


def _findings_block(findings: list[dict]) -> str:
    if not findings:
        return "Phát hiện của bộ luật: không có."
    lines = [f"- [{f['severity']}] {f['id']}: {f['title']}" + (f" | trích dẫn: {f['quotes']}" if f["quotes"] else "")
             for f in findings]
    return "Phát hiện của bộ luật (tín hiệu cố định, hãy xét theo ngữ cảnh):\n" + "\n".join(lines)


def build_graph(config: Config, tools: list[BaseTool] | None = None, llm=None, checkpointer=None):
    if tools is None:
        from roles.investigator.tools import make_tools
        tools = make_tools(config)
    llm = llm or make_llm(config)
    by_name = {t.name: t for t in tools}
    with_tools = llm.bind_tools(tools)
    judge = llm.with_structured_output(AgentVerdict, strict=True).with_retry(
        retry_if_exception_type=(ValidationError,), stop_after_attempt=3, wait_exponential_jitter=False)

    def load_case(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        store, sid = runtime.context.store, state["session_id"]
        ensure_extracted(store, sid, config)
        evidence = session_evidence(store, sid)
        return {"evidence": evidence, "turn_start": len(state.get("messages") or []), "verdict": None}

    def rule_signals(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        assessment = runtime.context.assessment or assess_case(runtime.context.store, state["session_id"], config)
        findings = [{"id": r.finding_id, "severity": r.severity, "title": r.title,
                     "quotes": [loc.quote for loc in r.where if loc.quote]} for r in assessment.reasons]
        case = f"{fence_evidence(state['evidence']) or '(không có văn bản bằng chứng)'}\n\n{_findings_block(findings)}"
        return {"rule_findings": findings,
                "messages": [SystemMessage(JUDGE_PROMPT, id="system"), HumanMessage(case)]}

    def agent(state: CaseState) -> dict:
        rounds = sum(1 for m in _turn(state) if isinstance(m, AIMessage) and m.tool_calls)
        new: list[AnyMessage] = []
        if rounds < config.assistant.max_iterations:
            ai = _masked_invoke(with_tools, state["messages"])
            if ai.tool_calls:
                unknown = [ToolMessage(json.dumps({"status": "tool_error", "detail": f"không có công cụ {c['name']}"}),
                                       tool_call_id=c["id"], name=c["name"])
                           for c in ai.tool_calls if c["name"] not in by_name]
                return {"messages": [ai, *unknown]}
            new.append(ai)
        verdict = _masked_invoke(judge, [*state["messages"], *new, HumanMessage(FINAL_PROMPT)])
        return {"messages": new, "verdict": verdict}

    def route(state: CaseState) -> list[str] | str:
        if state.get("verdict") is not None:
            return "verify"
        names = [c["name"] for c in state["messages"][-1].tool_calls if c["name"] in by_name]
        return list(dict.fromkeys(names)) or "agent"

    def tool_node(tool: BaseTool):
        def run(state: CaseState) -> dict:
            last = next(m for m in reversed(state["messages"]) if isinstance(m, AIMessage))
            out = []
            for call in last.tool_calls:
                if call["name"] != tool.name:
                    continue
                try:
                    res: Any = tool.invoke(call["args"])
                except Exception as exc:
                    res = {"status": "tool_error", "detail": str(exc)}
                out.append(ToolMessage(json.dumps(res, ensure_ascii=False, default=str),
                                       tool_call_id=call["id"], name=tool.name))
            return {"messages": out}
        return run

    def verify_node(state: CaseState) -> dict:
        turn = _turn(state)
        result = verify(state["verdict"], state["evidence"], state["rule_findings"],
                        _tool_results(state["messages"]), config)
        called = [c["name"] for m in turn if isinstance(m, AIMessage) for c in m.tool_calls]
        return {"result": {**result, "tools_called": called}}

    g = StateGraph(CaseState, context_schema=CaseContext)
    g.add_node("load_case", load_case)
    g.add_node("rule_signals", rule_signals)
    g.add_node("agent", agent)
    g.add_node("verify", verify_node)
    for name, t in by_name.items():
        g.add_node(name, tool_node(t))
        g.add_edge(name, "agent")
    g.add_edge(START, "load_case")
    g.add_edge("load_case", "rule_signals")
    g.add_edge("rule_signals", "agent")
    g.add_conditional_edges("agent", route, [*by_name, "agent", "verify"])
    g.add_edge("verify", END)
    return g.compile(checkpointer=checkpointer)


def _loads(text: Any) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return text


def ensure_extracted(store: SessionStore, session_id: str, config: Config) -> None:
    evidence = session_evidence(store, session_id)
    versions = store.get_facts(session_id)
    if evidence and (not versions or set(versions[-1]["facts"].get("based_on") or []) != set(evidence)):
        from common.llm.main import make_client
        extract_session(store, session_id, make_client(config), config.assistant.extract_model or config.assistant.model)


def investigate(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None,
                assessment: CaseAssessment | None = None):
    from langgraph.checkpoint.sqlite import SqliteSaver

    path = ROOT / config.assistant.agent_memory_path
    path.parent.mkdir(parents=True, exist_ok=True)
    result: dict = {}
    with SqliteSaver.from_conn_string(str(path)) as saver:
        graph = build_graph(config, tools, llm, saver)
        for update in graph.stream({"session_id": session_id},
                                   {"configurable": {"thread_id": session_id},
                                    "recursion_limit": 4 * config.assistant.max_iterations + 20},
                                   context=CaseContext(store, assessment), stream_mode="updates"):
            for node, delta in update.items():
                for m in (delta or {}).get("messages") or []:
                    if isinstance(m, AIMessage):
                        for c in m.tool_calls:
                            yield {"type": "tool_call", "name": c["name"], "arguments": c["args"]}
                    elif isinstance(m, ToolMessage):
                        yield {"type": "tool_result", "name": m.name, "result": _loads(m.content)}
                if node == "verify":
                    result = delta["result"]
    return result


def judge_case(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None) -> dict:
    events = investigate(store, session_id, config, tools=tools, llm=llm)
    while True:
        try:
            next(events)
        except StopIteration as stop:
            return stop.value


_SUMMARY = {
    CaseVerdict.HIGH_RISK: "Rủi ro cao: dừng giao dịch, không chuyển tiền hay gửi mã OTP.",
    CaseVerdict.SUSPICIOUS: "Có dấu hiệu đáng ngờ: chỉ trả tiền sau khi đã kiểm tra hàng tận tay.",
    CaseVerdict.VERIFICATION_REQUIRED: "Chưa đủ thông tin để đánh giá: thiếu dữ kiện không có nghĩa là an toàn.",
    CaseVerdict.LOW_RISK: "Chưa thấy dấu hiệu rủi ro. Vẫn chỉ trả tiền sau khi đã xem hàng tận tay.",
}
NO_VERDICT = "Bộ điều tra AI chưa kết luận được (thiếu API key hoặc đang lỗi). Các dấu hiệu bên dưới chỉ là kết quả tra cứu, chưa phải kết luận."


def conclude(store: SessionStore, session_id: str, base: CaseAssessment, result: dict | None) -> CaseAssessment:
    if not result:
        return base.model_copy(update={"summary": NO_VERDICT})
    verdict = CaseVerdict(result["verdict"].lower())
    grounded = [r for r in result["reasons"] if r["grounded"]]
    return base.model_copy(update={
        "verdict": verdict, "score": float(result["score"]),
        "summary": grounded[0]["text"] if grounded else _SUMMARY[verdict],
        "agent": AgentConclusion(reasons=grounded, tools_called=result.get("tools_called") or [],
                                 floors_applied=result.get("floors_applied") or []),
        "transfer_gate": transfer_gate(store, session_id, verdict, base.findings)})


def case_steps(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None):
    salt = config.model_dump_json()
    saved = store.get_assessment(session_id)
    if saved and saved[0] == store.inputs_stamp(session_id, salt):
        return saved[1]
    try:
        ensure_extracted(store, session_id, config)
    except ValueError as exc:
        yield {"type": "status", "stage": "extract_failed", "detail": str(exc)}
    steps = rule_steps(store, session_id, config)
    try:
        while True:
            yield {"type": "status", "stage": "assessing", "name": next(steps)}
    except StopIteration as stop:
        base = stop.value
    yield {"type": "status", "stage": "assessing", "name": "investigate"}
    try:
        result = yield from investigate(store, session_id, config, tools=tools, llm=llm, assessment=base)
    except Exception:  # noqa: BLE001
        result = None
    data = conclude(store, session_id, base, result).model_dump_json()
    if result:
        store.set_assessment(session_id, store.inputs_stamp(session_id, salt), data)
    return data


def case_json(store: SessionStore, session_id: str, config: Config) -> str:
    steps = case_steps(store, session_id, config)
    while True:
        try:
            next(steps)
        except StopIteration as stop:
            return stop.value


def cached_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    return CaseAssessment.model_validate_json(case_json(store, session_id, config))
