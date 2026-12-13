from __future__ import annotations

import json
import os
import re
from typing import Any, Sequence

from langchain_core.exceptions import ModelError
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import RetryPolicy
from openai import APIConnectionError, APIResponseValidationError, APIStatusError
from pydantic import BaseModel

from phases.risk_detection.main import assess_case, rule_steps, transfer_gate
from common.config import ROOT, Config
from common.llm import PROVIDERS
from phases.investigator.context import (DEVELOP_PROMPT, JUDGE_PROMPT, PLAN_PROMPT, SUMMARIZE_PROMPT,
                                         VERDICT_CLASSES, VERDICT_PROMPT)
from phases.investigator.schema import AgentJudgment, AgentVerdict, CaseContext, CaseState
from common.masking import NOTE, Masker
from common.runtime import drain_steps
from phases.extractor.main import account_numbers, customer_numbers, extract_session, fence_evidence, is_grounded, session_evidence
from common.schema import AgentConclusion, CaseAssessment, CaseVerdict, Fact, TransactionFacts
from common.store.main import SessionStore
from common.threat_feeds import normalize_phone
from common.tools.bank_account import mentions_number


def make_llm(config: Config):
    from langchain_openai import ChatOpenAI

    a = config.assistant
    if a.backend not in PROVIDERS:
        raise ValueError(f"backend '{a.backend}' is not supported in agent verdict mode (use one of {', '.join(PROVIDERS)})")
    base_url, key_env = PROVIDERS[a.backend]
    extra: dict = {"use_responses_api": True} if a.backend == "openai" else {}
    if a.backend == "openrouter":
        extra["extra_body"] = {"provider": {"require_parameters": True, "ignore": ["google-vertex"]}}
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


VERDICTS = ("LOW_RISK", "VERIFICATION_REQUIRED", "SUSPICIOUS", "HIGH_RISK")
HIT_TOOLS = {"check_url_reputation", "lookup_threat_intel", "check_bank_account"}
CHECK_TOOLS = {"bank_account_reputation": "check_bank_account", "safe_browsing": "check_url_reputation",
               "urlhaus": "check_url_reputation", "virustotal": "check_url_reputation"}
SKIP_IF_CHECKED = {"bank_account_reputation", "blacklist", "expand"}


def _checked_reasons(verdict: dict, evidence: dict[str, str], lookups: dict[str, str]) -> list[dict]:
    known = {**evidence, **lookups}
    reasons = []
    for r in verdict.get("reasons") or []:
        source, quote = r.get("evidence_id", ""), r.get("quote", "").strip()
        # Recover a mistyped ID only from a unique literal passage, never a paraphrase.
        if source not in known and len(quote.split()) >= 3:
            matches = [key for key, text in known.items() if quote in text]
            if len(matches) == 1:
                source = matches[0]
        grounded = is_grounded(Fact(value="-", source=source, quote=quote), known)
        reasons.append({"text": r.get("text", ""), "quote": quote, "evidence_id": source,
                        "grounded": grounded, "source": "lookup" if source in lookups else "case"})
    return reasons


def verify(verdict: dict, evidence: dict[str, str], rule_findings: list[dict],
           tool_results: list[tuple[str, dict]], lookups: dict[str, str] | None = None) -> dict:
    v = verdict.get("verdict") if verdict.get("verdict") in VERDICTS else "VERIFICATION_REQUIRED"
    floors: list[str] = []
    reasons = _checked_reasons(verdict, evidence, lookups or {})
    dropped = sum(not r["grounded"] for r in reasons)
    if dropped:
        floors.append(f"dropped {dropped} ungrounded reason(s)")

    def raise_to(target: str, why: str) -> None:
        nonlocal v
        new_v = max(v, target, key=VERDICTS.index)
        if new_v != v:
            floors.append(f"{why}: {v} -> {new_v}")
            v = new_v

    if dropped == len(reasons) and v in ("HIGH_RISK", "SUSPICIOUS"):
        floors.append(f"no grounded reason: {v} -> VERIFICATION_REQUIRED")
        v = "VERIFICATION_REQUIRED"
    for f in rule_findings:
        if f["severity"] == "critical":
            raise_to("HIGH_RISK", f"critical rule {f['id']}")
    for name, res in tool_results:
        if name in HIT_TOOLS and res.get("status") == "hit":
            raise_to("SUSPICIOUS", f"tool hit {name}")
    if not any((t or "").strip() for t in evidence.values()):
        raise_to("VERIFICATION_REQUIRED", "no evidence text")

    return {"verdict": v, "reasons": reasons, "floors_applied": floors,
            "rule_findings": [f["id"] for f in rule_findings]}


def _direct_hits(messages: list[AnyMessage], evidence: dict[str, str], customer: list[str]) -> list[tuple[str, dict]]:
    # Secondary sources can inform the judge, but cannot by themselves force a warning.
    sources = "\n\n".join(evidence.values())
    direct = {c["id"] for m in messages if isinstance(m, AIMessage) for c in m.tool_calls
              if c["name"] in HIT_TOOLS and _has_target(c, sources, customer)}
    out = []
    for m in messages:
        if isinstance(m, ToolMessage) and m.tool_call_id in direct:
            try:
                result = json.loads(m.content)
            except (TypeError, ValueError):
                continue
            if isinstance(result, dict) and result.get("status") == "hit":
                out.append((m.name, result))
    return out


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


def _checks_block(checks: dict[str, str]) -> str:
    if not checks:
        return "Tra cứu tự động: chưa có."
    return ("Tra cứu tự động đã chạy trước cuộc điều tra. Đừng gọi lại công cụ cho cùng đối tượng, trừ khi trạng thái "
            "là tool_error hoặc not_checked. no_match không bao giờ là bằng chứng an toàn.\n" + fence_evidence(checks))


def _fill(template: str, **values: str) -> str:
    return re.sub(r"\[(DOC|CLASSES|RESULT)\]", lambda m: values[m.group(1).lower()], template)


def _classes(final: bool) -> str:
    return "\n".join(f"* `{k}`: {v}" for k, v in VERDICT_CLASSES.items() if not (final and k == "NOT_ENOUGH_INFO"))


def _call_key(call: dict) -> tuple[str, str]:
    return call["name"], json.dumps(call["args"], sort_keys=True, ensure_ascii=False)


def _account_target(value: str) -> str:
    return re.sub(r"\D", "", value.rsplit("·", 1)[-1])


def _target_key(kind: str, value: Any) -> str:
    value = str(value or "").strip()
    if kind == "bank_account":
        value = _account_target(value)
    elif kind == "phone":
        value = normalize_phone(value)
    elif kind == "domain":
        value = value.lower().rstrip(".")
    else:
        value = value.rstrip("/")
    return f"{kind}|{value}"


def _call_target(call: dict) -> str | None:
    args = call["args"]
    if call["name"] == "check_bank_account":
        return _target_key("bank_account", args.get("account_number"))
    if call["name"] == "lookup_threat_intel" and args.get("kind") in ("bank_account", "phone", "domain"):
        return _target_key(args["kind"], args.get("value"))
    if call["name"] == "expand_short_link":
        return _target_key("link", args.get("url"))
    return None


def _has_target(call: dict, sources: str, customer: Sequence[str] = ()) -> bool:
    name, args = call["name"], call["args"]
    if name == "web_search":
        query = str(args.get("query") or "")
        return not any(mentions_number(query, p.lstrip("+")) or
                       (p.startswith("0") and mentions_number(query, "84" + p[1:])) for p in customer)
    if name == "parse_vietqr":
        payload = str(args.get("payload") or "").strip()
        return payload.startswith(("000201", "2|99|")) and payload in sources
    if name == "check_bank_account" or (name == "lookup_threat_intel" and args.get("kind") in ("phone", "bank_account")):
        raw = args.get("account_number") if name == "check_bank_account" else args.get("value")
        digits = re.sub(r"\D", "", str(raw or ""))
        if name == "check_bank_account" or args.get("kind") == "bank_account":
            return digits in account_numbers(sources)
        return normalize_phone(str(raw or "")) not in customer and len(digits) >= 6 and mentions_number(sources, digits)
    if name == "check_official_domain":
        target = args.get("domain_or_url")
    elif name in {"fetch_page", "expand_short_link", "check_url_reputation"}:
        target = args.get("url")
    elif name == "lookup_threat_intel" and args.get("kind") in ("url", "domain"):
        target = args.get("value")
    else:
        return True
    value = re.sub(r"^https?://", "", str(target or "").strip(), flags=re.I).rstrip("/")
    if "." not in value.split("/", 1)[0] or re.search(r"\s", value):
        return False
    return bool(re.search(r"(?<![\w.@/-])(?:https?://)?" + re.escape(value) + r"(?![\w@-]|\.\w)", sources, re.I))


def build_graph(config: Config, tools: list[BaseTool] | None = None, llm=None, checkpointer=None):
    if tools is None:
        from phases.investigator.tools.main import make_tools
        tools = make_tools(config)
    llm = llm or make_llm(config)
    by_name = {t.name: t for t in tools}
    planner = llm.bind_tools(tools)

    retry = RetryPolicy(max_attempts=1 + config.assistant.investigator_max_retries, retry_on=_retry_model_error)
    judge_final = llm.with_structured_output(AgentVerdict, strict=True)
    judge_step = llm.with_structured_output(AgentJudgment, strict=True)

    def ask(prompt: str) -> list[AnyMessage]:
        return [SystemMessage(JUDGE_PROMPT), HumanMessage(prompt)]

    def doc(state: CaseState) -> str:
        return "\n\n".join([state["case"], *(state.get("record") or [])])

    def load_case(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        store, sid = runtime.context.store, state["session_id"]
        ensure_extracted(store, sid, config)
        evidence = session_evidence(store, sid)
        versions = store.get_facts(sid)
        facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
        update = {"evidence": evidence, "customer_phones": sorted(customer_numbers(facts)),
                  "turn_start": len(state.get("messages") or []), "verdict": None,
                  "iteration": 0, "acted": False}
        if state.get("record"):
            update["record"] = ["## Lượt điều tra mới\nBằng chứng có thể đã được cập nhật kể từ lượt trước."]
        return update

    def rule_signals(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        assessment = runtime.context.assessment or assess_case(runtime.context.store, state["session_id"], config)
        findings = [{"id": r.finding_id, "severity": r.severity, "title": r.title,
                     "signal": r.explanation if r.finding_id.startswith("SCAM_") else "",
                     "quotes": [loc.quote for loc in r.where if loc.quote]} for r in assessment.reasons]
        checks = {f"tool_check_{i}": _flat(c.model_dump(exclude={"evidence_ids"}, exclude_defaults=True))[:2000]
                  for i, c in enumerate(assessment.checks, 1)}
        case = (f"{fence_evidence(state['evidence']) or '(không có văn bản bằng chứng)'}\n\n"
                f"{_findings_block(findings)}\n\n{_checks_block(checks)}")
        hits = [(CHECK_TOOLS[c.check], {"status": "hit"}) for c in assessment.checks
                if c.status == "hit" and c.check in CHECK_TOOLS]
        checked = sorted({_target_key(c.kind, c.target) for c in assessment.checks
                          if c.check in SKIP_IF_CHECKED and c.status in ("hit", "no_match", "ok", "miss")})
        retry_targets = [("STK: " + _account_target(c.target) if c.kind == "bank_account" else c.target)
                         for c in assessment.checks if c.kind in ("bank_account", "phone", "link")
                         and c.status in ("not_checked", "tool_error")]
        return {"rule_findings": findings, "case": f"## Vụ việc\n{case}", "tool_evidence": checks, "lookup_hits": hits,
                "checked": checked, "retry_targets": retry_targets}

    def plan(state: CaseState) -> dict:
        ai = _masked_invoke(planner, ask(_fill(PLAN_PROMPT, doc=doc(state))))
        done = {_call_key(c) for m in state.get("messages") or [] if isinstance(m, AIMessage) for c in m.tool_calls}
        checked = set(state.get("checked") or [])
        lookups = "\n".join(text for key, text in state.get("tool_evidence", {}).items()
                            if not key.startswith("tool_check_"))
        sources = "\n\n".join([*state["evidence"].values(), *state["retry_targets"], lookups])
        calls = []
        for c in ai.tool_calls:
            key = _call_key(c)
            # The case already contains the static analysis of all attachments.
            if c["name"] == "analyze_content":
                value = str(c["args"].get("value") or "").strip()
                if not value or value not in lookups:
                    continue
            if (c["name"] in by_name and key not in done and _call_target(c) not in checked
                    and _has_target(c, sources, state["customer_phones"])):
                calls.append(c)
                done.add(key)
        record = []
        update: dict = {"iteration": state.get("iteration", 0) + 1, "acted": bool(calls)}
        if calls:
            record.append("## Hành động\n" + "\n".join(f"{c['name']}({_call_key(c)[1]})" for c in calls))
            update["messages"] = [AIMessage(content="", tool_calls=calls)]
        return {**update, "record": record}

    def route_plan(state: CaseState) -> list[str] | str:
        if not state.get("acted"):
            return "judge"
        return list(dict.fromkeys(c["name"] for c in state["messages"][-1].tool_calls))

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

    def summarize(state: CaseState) -> dict:
        messages = state["messages"]
        last_plan = max(i for i, m in enumerate(messages) if isinstance(m, AIMessage))
        n = sum(isinstance(m, ToolMessage) for m in messages[:last_plan])
        found, lookups = [], {}
        for m in messages[last_plan + 1:]:
            if not isinstance(m, ToolMessage):
                continue
            n += 1
            result = f"{m.name}: {str(m.content)[:6000]}"
            summary = _masked_invoke(llm, ask(_fill(SUMMARIZE_PROMPT, doc=doc(state), result=result))).text.strip()
            if summary and summary.upper() != "NONE":
                tid = f"tool_{n}"
                lookups[tid] = f"{m.name}\n{_flat(_loads(m.content))}"[:2000]
                found.append(f"- {m.name}: {summary}\n{fence_evidence({tid: lookups[tid]})}")
        return {"record": ["## Bằng chứng\n" + ("\n".join(found) or "Không có bằng chứng mới.")],
                "tool_evidence": lookups}

    def develop(state: CaseState) -> dict:
        analysis = _masked_invoke(llm, ask(_fill(DEVELOP_PROMPT, doc=doc(state)))).text.strip()
        return {"record": ["## Phân tích\n" + analysis]}

    def judge(state: CaseState, runtime: Runtime[CaseContext]) -> dict:
        final = state["iteration"] >= config.assistant.max_iterations or not state.get("acted")
        attempt = runtime.execution_info.node_attempt
        prompt = _fill(VERDICT_PROMPT, classes=_classes(final), doc=doc(state))
        if attempt > 1:
            prompt += ("\nKiểm tra lại trích dẫn. Chép một cụm ngắn liền mạch từ bằng chứng gốc, "
                       "giữ cả dấu câu, ký hiệu và đúng id. Không trích từ phần tóm tắt hay phân tích.")
        j = _masked_invoke(judge_final if final else judge_step, ask(prompt))
        if not final and j.get("verdict") == "NOT_ENOUGH_INFO":
            return {"record": ["## Nhận định\nChưa đủ thông tin. Còn thiếu: " + (j.get("missing") or "không nêu rõ")]}
        if j.get("verdict") in ("HIGH_RISK", "SUSPICIOUS") and attempt < retry.max_attempts and state["evidence"]:
            reasons = _checked_reasons(j, state["evidence"], state["tool_evidence"])
            if not any(r["grounded"] for r in reasons):
                raise ValueError("No verifiable citation for the proposed warning")
        return {"verdict": {"verdict": j.get("verdict"), "reasons": j.get("reasons") or []}}

    def route_judge(state: CaseState) -> str:
        return "verify" if state.get("verdict") is not None else "plan"

    def verify_node(state: CaseState) -> dict:
        turn = _turn(state)
        result = verify(state["verdict"], state["evidence"], state["rule_findings"],
                        _direct_hits(state["messages"], state["evidence"], state["customer_phones"]) + (state.get("lookup_hits") or []),
                        state.get("tool_evidence"))
        called = [c["name"] for m in turn if isinstance(m, AIMessage) for c in m.tool_calls]
        return {"result": {**result, "tools_called": called, "raw_verdict": state["verdict"].get("verdict")}}

    g = StateGraph(CaseState, context_schema=CaseContext)
    g.add_node("load_case", load_case)
    g.add_node("rule_signals", rule_signals)
    g.add_node("plan", plan, retry_policy=retry)
    g.add_node("summarize", summarize, retry_policy=retry)
    g.add_node("develop", develop, retry_policy=retry)
    g.add_node("judge", judge, retry_policy=retry)
    g.add_node("verify", verify_node)
    for name, t in by_name.items():
        g.add_node(name, tool_node(t))
        g.add_edge(name, "summarize")
    g.add_edge(START, "load_case")
    g.add_edge("load_case", "rule_signals")
    g.add_edge("rule_signals", "plan")
    g.add_conditional_edges("plan", route_plan, [*by_name, "judge"])
    g.add_edge("summarize", "develop")
    g.add_edge("develop", "judge")
    g.add_conditional_edges("judge", route_judge, ["plan", "verify"])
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
                assessment: CaseAssessment | None = None):
    from langgraph.checkpoint.sqlite import SqliteSaver

    path = ROOT / config.assistant.agent_memory_path
    path.parent.mkdir(parents=True, exist_ok=True)
    result: dict = {}
    with SqliteSaver.from_conn_string(str(path)) as saver:
        graph = build_graph(config, tools, llm, saver)
        for update in graph.stream({"session_id": session_id},
                                   {"configurable": {"thread_id": session_id},
                                    "recursion_limit": 6 * config.assistant.max_iterations + 20},
                                   context=CaseContext(store, assessment), stream_mode="updates"):
            for node, delta in update.items():
                if node in {"load_case", "rule_signals", "plan", "summarize", "develop", "judge", "verify"}:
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
    return drain_steps(case_steps(store, session_id, config))


def cached_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    return CaseAssessment.model_validate_json(case_json(store, session_id, config))
