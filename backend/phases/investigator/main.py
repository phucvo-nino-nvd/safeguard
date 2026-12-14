from __future__ import annotations

import json
import os
import re
from typing import Any
from uuid import uuid4

from langchain_core.exceptions import ModelError
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import RetryPolicy
from openai import APIConnectionError, APIResponseValidationError, APIStatusError
from pydantic import BaseModel

from common.config import ROOT, Config
from common.llm import PROVIDERS
from common.masking import NOTE, Masker
from common.runtime import drain_steps
from common.schema import AgentConclusion, CaseAssessment, CaseVerdict, TransactionFacts
from common.store.main import SessionStore
from phases.extractor.main import customer_numbers, extract_session, fence_evidence, fresh_nodes, session_evidence
from phases.investigator.assessment import local_assessment
from phases.investigator.context import DECISION_PROMPT, JUDGE_PROMPT, VERDICT_CLASSES, VERDICT_PROMPT
from phases.investigator.schema import AgentVerdict, CaseContext, CaseState
from phases.investigator.tools.decision import decision_options
from phases.investigator.tools.risk_detection.artifact import (
    analyze_artifact as analyze_artifact, analyze_bytes as analyze_bytes,
    analyze_local as analyze_local, analyze_upload as analyze_upload,
)
from phases.investigator.tools.risk_detection.results import attach_results
from phases.investigator.tools.risk_detection.transaction import detect_transaction as detect_transaction
from phases.investigator.transfer import transfer_gate
from phases.investigator.verifier import (
    CHECK_TOOLS, SKIP_IF_CHECKED, _account_target, _call_key, _call_target, _checked_reasons,
    _has_target, _may_call, _target_key, direct_results, verify,
)


def make_llm(config: Config):
    from langchain_openai import ChatOpenAI

    a = config.assistant
    if a.backend not in PROVIDERS:
        raise ValueError(f"backend '{a.backend}' is not supported in agent verdict mode (use one of {', '.join(PROVIDERS)})")
    base_url, key_env = PROVIDERS[a.backend]
    extra: dict = {"use_responses_api": True} if a.backend == "openai" else {}
    if a.backend == "openrouter":
        extra["extra_body"] = {"provider": {"require_parameters": True, "ignore": ["google-vertex"]}}
    elif a.backend == "vllm" and not a.thinking:
        extra["extra_body"] = {"chat_template_kwargs": {"enable_thinking": False}}
    # The graph owns retries so transport and output errors share one attempt limit.
    return ChatOpenAI(model=a.model, base_url=base_url, api_key=os.environ.get(key_env),
                      timeout=a.timeout, max_retries=0, **extra)


def _retry_model_error(exc: Exception) -> bool:
    if isinstance(exc, ModelError):
        return exc.is_retryable
    if isinstance(exc, APIStatusError):
        return exc.status_code in (408, 409, 429) or exc.status_code >= 500
    # Structured-output parsers raise ValueError for malformed or missing model output.
    return isinstance(exc, (APIConnectionError, APIResponseValidationError, ConnectionError, TimeoutError, ValueError))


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
    if out is None:
        raise ValueError("Investigator model returned no structured output")
    return mk.unmask_any(out.model_dump() if isinstance(out, BaseModel) else dict(out))


def _turn(state: CaseState) -> list[AnyMessage]:
    return state["messages"][state.get("turn_start", 0):]


def _flat(value: Any, key: str = "") -> str:
    if isinstance(value, dict):
        return "\n".join(_flat(v, f"{key}.{k}" if key else str(k)) for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(_flat(v, key) for v in value)
    return f"{key}: {value}" if key else str(value)


def _findings_block(findings: list[dict]) -> str:
    if not findings:
        return "Phát hiện của bộ luật: không có."
    lines = [f"- [{f['severity']}] {f['id']}: {f['title']}" + (f" | {f['signal']}" if f["signal"] else "")
             + (f" | trích dẫn: {f['quotes']}" if f["quotes"] else "")
             for f in findings]
    return "Phát hiện của bộ luật (tín hiệu cố định, hãy xét theo ngữ cảnh):\n" + "\n".join(lines)


def _fill(template: str, **values: str) -> str:
    return re.sub(r"\[(DOC|CLASSES|RESULT)\]", lambda m: values[m.group(1).lower()], template)


def _findings(assessment: CaseAssessment) -> list[dict]:
    return [{"id": r.finding_id, "severity": r.severity, "title": r.title,
             "signal": r.explanation if r.finding_id.startswith("SCAM_") else "",
             "quotes": [loc.quote for loc in r.where if loc.quote]} for r in assessment.reasons]


def _lookup_text(messages: list[AnyMessage]) -> dict[str, str]:
    results = [m for m in messages if isinstance(m, ToolMessage) and m.name != "check_transaction"]
    return {f"tool_{n}": f"{m.name}\n{_flat(_loads(m.content))}"[:2000] for n, m in enumerate(results, 1)}


def _transaction_signals(assessment: CaseAssessment) -> dict:
    checks = {f"tool_check_{i}": _flat(c.model_dump(exclude={"evidence_ids"}, exclude_defaults=True))[:2000]
              for i, c in enumerate(assessment.checks, 1)}
    checked = [_target_key(c.kind, c.target) for c in assessment.checks
               if c.check in SKIP_IF_CHECKED and c.status in ("hit", "no_match", "ok", "miss")]
    retry_targets = [("STK: " + _account_target(c.target) if c.kind == "bank_account" else c.target)
                     for c in assessment.checks if c.kind in ("bank_account", "phone", "link")
                     and c.status in ("not_checked", "tool_error")]
    return {"tool_evidence": checks, "checked": checked, "retry_targets": retry_targets}


_BLOCK_REASONS = {
    "unavailable": "công cụ không khả dụng",
    "invalid_arguments": "tham số không hợp lệ",
    "duplicate": "đã yêu cầu cùng phép tra",
    "already_checked": "đã có kết quả cho đối tượng này",
    "target_not_allowed": "đối tượng không có trong bằng chứng hoặc thuộc thông tin riêng của khách hàng",
}

_ERROR_CODES = (
    ("private_host", ("private", "nội bộ")), ("timeout", ("timeout", "timed out")),
    ("dns", ("resolve", "nameresolution", "getaddrinfo")), ("redirect", ("redirect",)), ("ssl", ("ssl", "certificate")),
    ("quota", ("quota", "429")), ("unavailable", ("unavailable", "connection")),
    ("invalid_input", ("unparseable", "no host", "scheme", "invalid")),
)


def _error_code(res: dict) -> str:
    text = f"{res.get('detail')} {res.get('error')}".lower()
    return next((code for code, keys in _ERROR_CODES if any(k in text for k in keys)), "other")


def _retryable(event: dict) -> bool:
    return event.get("outcome") == "tool_error" or (
        event.get("outcome") != "hit" and "tool_error" in (event.get("failed") or {}).values())


def _turn_calls(state: CaseState) -> list[dict]:
    return [c for m in _turn(state) if isinstance(m, AIMessage) for c in m.tool_calls]


def _steps(state: CaseState) -> str:
    calls = iter(_turn_calls(state))
    lines = []
    for e in state["action_history"]:
        if e["status"] == "blocked":
            lines.append(f"- {e['name']}: bị chặn vì {_BLOCK_REASONS[e['reason']]}")
            continue
        line = f"- {e['name']} {json.dumps(next(calls, {'args': {}})['args'], ensure_ascii=False)} → {e.get('outcome', 'đã chạy')}"
        if e.get("evidence_id"):
            line += f", kết quả ở {e['evidence_id']}"
        if e.get("failed"):
            line += ", chưa tra được: " + ", ".join(e["failed"])
        lines.append(line)
    return "\n".join(lines)


def build_graph(config: Config, tools: list[BaseTool] | None = None, llm=None, checkpointer=None):
    if tools is None:
        from phases.investigator.tools.main import make_tools
        tools = make_tools(config)
    llm = llm or make_llm(config)
    by_name = {t.name: t for t in tools if t.name != "analyze_content"}
    transaction = "check_transaction" in config.assistant.allowed_tools
    retry = RetryPolicy(max_attempts=1 + config.assistant.investigator_max_retries, retry_on=_retry_model_error)
    schema, catalog = decision_options(list(by_name.values()), transaction)
    instructions = JUDGE_PROMPT + "\n" + DECISION_PROMPT + catalog
    choose = llm.with_structured_output(schema, method="json_schema", strict=True)
    finish = llm.with_structured_output(AgentVerdict, strict=True)
    classes = "\n".join(f"* `{k}`: {v}" for k, v in VERDICT_CLASSES.items())

    def load_case(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        store, sid = runtime.context.store, state["session_id"]
        ensure_extracted(store, sid, config)
        evidence = session_evidence(store, sid)
        versions = store.get_facts(sid)
        facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
        history = state.get("messages") or []
        lookups = _lookup_text(history)
        checked = []
        if config.phish_agent.enabled and config.assistant.allow_web_search:
            for i, node in enumerate(fresh_nodes(store, sid) or [], 1):
                phish = node.get("phish") or {}
                if phish.get("status") in ("ok", "hit"):
                    checked.append(_target_key("phish_agent", node["value"]))
                    lookups[f"tool_phish_{i}"] = _flat({"url": node["value"], **phish})[:2000]
                elif phish.get("status") in ("not_checked", "tool_error"):
                    # A failed brand lookup leaves the URL eligible for further checks.
                    detail = phish.get("detail") if phish["status"] == "not_checked" else None
                    lookups[f"tool_phish_{i}"] = _flat({
                        "url": node["value"], "tool": "phish_agent", "status": phish["status"],
                        "detail": detail or "Chưa xác minh được thương hiệu",
                    })[:2000]
        return {"evidence": evidence, "customer_phones": sorted(customer_numbers(facts)),
                "turn_start": len(history), "verdict": None, "checked": checked,
                "tool_evidence": lookups, "retry_targets": [], "action_history": []}

    def decide(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        history = state["action_history"]
        final = len(history) >= config.assistant.max_iterations or not (by_name or transaction)
        attempt = runtime.execution_info.node_attempt
        doc = [fence_evidence(state["evidence"]) or "(không có văn bản bằng chứng)"]
        if runtime.context.assessment is not None:
            doc.append(_findings_block(_findings(runtime.context.assessment)))
        if state["tool_evidence"]:
            doc.append(fence_evidence(state["tool_evidence"]))
        prompt = _fill(VERDICT_PROMPT, classes=classes, doc="\n\n".join(doc))
        if history:
            prompt += ("\nCác phép tra đã yêu cầu trong lượt này. Không lặp lại phép tra đã có kết quả hoặc bị chặn; "
                       "phép tra bị lỗi chỉ thử lại một lần.\n" + _steps(state))
        if attempt > 1:
            prompt += "\nKiểm tra lại trích dẫn. Chép nguyên văn một cụm liền mạch và đúng id từ bằng chứng."
        prompt += "\n\n# Kết luận của bạn" if final else "\n\n# Chọn hành động tiếp theo"
        messages = [SystemMessage(JUDGE_PROMPT if final else instructions), HumanMessage(prompt)]
        if final:
            args = _masked_invoke(finish, messages)
        else:
            action = _masked_invoke(choose, messages).get("action")
            if not isinstance(action, dict) or not isinstance(action.get("arguments"), dict) or not action.get("name"):
                raise ValueError("Invalid investigation decision")
            args = {k: v for k, v in action["arguments"].items() if v is not None}
            if action["name"] != "finish":
                call = {"id": uuid4().hex, "name": action["name"], "args": args}
                key = _call_key(call)
                earlier = {_call_key(c) for m in state["messages"][:state.get("turn_start", 0)]
                           if isinstance(m, AIMessage) for c in m.tool_calls if c["name"] != "check_transaction"}
                prior = [e for c, e in zip(_turn_calls(state), [e for e in history if e["status"] == "executed"])
                         if _call_key(c) == key]
                sources = "\n\n".join([*state["evidence"].values(), *state["retry_targets"],
                                        *(v for k, v in state["tool_evidence"].items() if not k.startswith("tool_check_"))])
                name = call["name"]
                reason = None
                if name == "check_transaction":
                    if not transaction:
                        reason = "unavailable"
                    elif args:
                        reason = "invalid_arguments"
                    elif runtime.context.assessment is not None:
                        reason = "already_checked"
                elif name not in by_name:
                    name, reason = "unknown", "unavailable"
                elif key in earlier or (prior and (len(prior) > 1 or not _retryable(prior[0]))):
                    reason = "duplicate"
                elif _call_target(call) in state["checked"]:
                    reason = "already_checked"
                elif not _may_call(call, sources, state["customer_phones"]):
                    reason = "target_not_allowed"
                event = {"name": name, "status": "selected", **({"attempt": attempt} if attempt > 1 else {})}
                if reason:
                    event.update(status="blocked", reason=reason)
                update = {"action_history": [*history, event]}
                if not reason:
                    update["messages"] = [AIMessage(content="", tool_calls=[call])]
                return update
        verdict = AgentVerdict.model_validate(args).model_dump()
        if verdict["verdict"] in ("HIGH_RISK", "SUSPICIOUS") and attempt < retry.max_attempts and state["evidence"]:
            reasons = _checked_reasons(verdict, state["evidence"], state["tool_evidence"])
            if not any(r["grounded"] for r in reasons):
                raise ValueError("No verifiable citation for the proposed warning")
        event = {"name": "finish", "status": "selected", **({"attempt": attempt} if attempt > 1 else {})}
        if final:
            event.update(status="forced", reason="iteration_limit" if by_name or transaction else "no_tools")
        return {"verdict": verdict, "action_history": [*history, event]}

    def route(state: CaseState) -> str:
        if state["verdict"] is not None:
            return "verify"
        return "decide" if state["action_history"][-1]["status"] == "blocked" else "run_tool"

    def run_tool(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        call = state["messages"][-1].tool_calls[0]
        name = call["name"]
        update = {}
        if name == "check_transaction":
            assessment = local_assessment(runtime.context.store, state["session_id"], config)
            runtime.context.assessment = assessment
            update = _transaction_signals(assessment)
            update["checked"].extend(state["checked"])
            res = {"status": "ok", "findings": len(assessment.reasons), "checks": len(assessment.checks)}
        else:
            try:
                res = by_name[name].invoke(call["args"])
            except Exception as exc:
                res = {"status": "tool_error", "detail": type(exc).__name__}
        msg = ToolMessage(json.dumps(res, ensure_ascii=False, default=str), tool_call_id=call["id"], name=name)
        lookups = {**state["tool_evidence"], **update.get("tool_evidence", {})}
        if name != "check_transaction":
            lookups.update(_lookup_text([*state["messages"], msg]))
        event = {**state["action_history"][-1], "status": "executed"}
        if name != "check_transaction":
            n = sum(isinstance(m, ToolMessage) and m.name != "check_transaction" for m in [*state["messages"], msg])
            event["evidence_id"] = f"tool_{n}"
        if isinstance(res, dict):
            outcome = "tool_error" if res.get("error") else res.get("status")
            if outcome in ("ok", "hit", "miss", "no_match", "not_checked", "tool_error"):
                event["outcome"] = outcome
            if outcome == "tool_error":
                event["error"] = _error_code(res)
            failed = res.get("failed") if name == "check_url_reputation" and isinstance(res.get("failed"), dict) else {}
            failed = {k: v for k, v in failed.items()
                      if k in ("safe_browsing", "urlhaus", "virustotal") and v in ("tool_error", "not_checked")}
            if failed:
                event["failed"] = failed
        return {**update, "messages": [msg], "tool_evidence": lookups,
                "action_history": [*state["action_history"][:-1], event]}

    def verify_node(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        ctx = runtime.context
        if ctx.assessment is None:
            ctx.assessment = local_assessment(ctx.store, state["session_id"], config)
        direct = {a["artifact_id"]: a["text"] for a in ctx.store.get_attachments(state["session_id"]) if a.get("text")}
        results = direct_results(state["messages"], direct, state["customer_phones"])
        hits = [(call["name"], res) for call, res, _ in results if res.get("status") == "hit"]
        hits.extend((CHECK_TOOLS[c.check], {"status": "hit"}) for c in ctx.assessment.checks
                    if c.status == "hit" and c.check in CHECK_TOOLS)
        for node in fresh_nodes(ctx.store, state["session_id"]) or []:
            if (_target_key("phish_agent", node["value"]) in state["checked"]
                    and (node.get("phish") or {}).get("status") == "hit"
                    and _has_target({"name": "phish_agent", "args": {"url": node["value"]}}, "\n".join(direct.values()))):
                hits.append(("phish_agent", node["phish"]))
        if results:
            attach_results(ctx.assessment, results)
        result = verify(state["verdict"], state["evidence"], _findings(ctx.assessment), hits, state["tool_evidence"])
        called = [c["name"] for m in _turn(state) if isinstance(m, AIMessage) for c in m.tool_calls]
        return {"result": {**result, "tools_called": called, "raw_verdict": state["verdict"]["verdict"],
                           "action_history": state["action_history"]}}

    g = StateGraph(CaseState, context_schema=CaseContext)
    g.add_node("load_case", load_case)
    g.add_node("decide", decide, retry_policy=retry)
    g.add_node("run_tool", run_tool)
    g.add_node("verify", verify_node)
    g.add_edge(START, "load_case")
    g.add_edge("load_case", "decide")
    g.add_conditional_edges("decide", route, ["decide", "run_tool", "verify"])
    g.add_edge("run_tool", "decide")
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
        from common.llm import LlmClient
        extract_session(store, session_id, LlmClient(config), config.assistant.extract_model or config.assistant.model)


def investigate(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None,
                context: CaseContext | None = None):
    from langgraph.checkpoint.sqlite import SqliteSaver

    path = ROOT / config.assistant.agent_memory_path
    path.parent.mkdir(parents=True, exist_ok=True)
    result: dict = {}
    with SqliteSaver.from_conn_string(str(path)) as saver:
        graph = build_graph(config, tools, llm, saver)
        for update in graph.stream({"session_id": session_id},
                                   {"configurable": {"thread_id": f"investigator-v2:{session_id}"},
                                    "recursion_limit": 6 * config.assistant.max_iterations + 20},
                                   context=context or CaseContext(store), stream_mode="updates"):
            for node, delta in update.items():
                if node in {"load_case", "decide", "verify"}:
                    yield {"type": "status", "stage": "investigation_step", "name": node}
                for m in (delta or {}).get("messages") or []:
                    if isinstance(m, AIMessage):
                        for c in m.tool_calls:
                            yield {"type": "tool_call", "name": c["name"], "arguments": c["args"], "call_id": c["id"]}
                    elif isinstance(m, ToolMessage):
                        yield {"type": "tool_result", "name": m.name, "result": _loads(m.content), "call_id": m.tool_call_id}
                if node == "verify":
                    result = delta["result"]
    return result


def judge_case(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None) -> dict:
    return drain_steps(investigate(store, session_id, config, tools=tools, llm=llm))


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
        "verdict": verdict,
        "summary": grounded[0]["text"] if grounded else _SUMMARY[verdict],
        "agent": AgentConclusion(reasons=grounded, tools_called=result.get("tools_called") or [],
                                 floors_applied=result.get("floors_applied") or []),
        "transfer_gate": transfer_gate(store, session_id, verdict, [r.finding_id for r in base.reasons])})


def case_steps(store: SessionStore, session_id: str, config: Config, *, tools=None, llm=None):
    salt = "investigator-v2:" + config.model_dump_json()
    saved = store.get_assessment(session_id)
    if saved and saved[0] == store.inputs_stamp(session_id, salt):
        return saved[1]
    context = CaseContext(store)
    yield {"type": "status", "stage": "assessing", "name": "investigate"}
    try:
        result = yield from investigate(store, session_id, config, tools=tools, llm=llm, context=context)
    except Exception:  # noqa: BLE001
        result = None
    base = context.assessment or local_assessment(store, session_id, config)
    data = conclude(store, session_id, base, result).model_dump_json()
    if result:
        store.set_assessment(session_id, store.inputs_stamp(session_id, salt), data)
    return data


def case_json(store: SessionStore, session_id: str, config: Config) -> str:
    return drain_steps(case_steps(store, session_id, config))


def cached_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    return CaseAssessment.model_validate_json(case_json(store, session_id, config))
