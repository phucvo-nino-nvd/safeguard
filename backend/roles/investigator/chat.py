from __future__ import annotations

import inspect
import json
from typing import Any, Callable, Iterator, Optional

from roles.guardrail.main import case_steps, hydrate_unread_urls
from common.schema import CaseAssessment, CaseVerdict

from common.config import Config
from roles.investigator.context import EXPLAIN_PROMPT, LAYOUT_REMINDER, TITLE_PROMPT
from common.schema import ChatResult
from common.llm.main import make_client
from roles.extractor.main import extract_session, session_evidence
from common.store.main import SessionStore
from roles.investigator.main import investigate
from roles.investigator.tools import call_tool, enabled_tools


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def build_memory(store: SessionStore, sid: str) -> list[dict]:
    raw_msgs = [m for m in store.get_messages(sid)[-16:] if m["role"] in ("user", "assistant", "tool")]
    while raw_msgs and raw_msgs[0]["role"] == "tool":
        raw_msgs.pop(0)
    out: list[dict] = []
    pending_tools = 0
    for m in raw_msgs:
        role = m["role"]
        content = m.get("content") or ""
        if role == "user":
            pending_tools = 0
            out.append({"role": "user", "content": content})
        elif role == "assistant":
            msg: dict = {"role": "assistant", "content": content}
            if m.get("tool_calls"):
                msg["tool_calls"] = m["tool_calls"]
                pending_tools = len(m["tool_calls"])
            else:
                pending_tools = 0
            out.append(msg)
        elif role == "tool":
            if pending_tools > 0:
                pending_tools -= 1
                out.append({"role": "tool", "content": content[:800]})
    attachments = store.get_attachments(sid)
    if attachments:
        note = "Attached evidence in <case>: " + ", ".join(
            f"{a['artifact_id']} ({a['kind']}: {a['filename']})" for a in attachments
        )
        out.insert(0, {"role": "system", "content": note})
    return out


_UNKNOWN = {
    "facts_not_extracted": "chưa trích được dữ kiện nào",
    "product": "món hàng", "asking_price": "giá bán",
    "payment_method": "cách thanh toán", "seller_identity": "người bán là ai",
}


def _cell(text: str) -> str:
    return " ".join((text or "").split()).replace("|", "\\|")


_TOOL_VI = {
    "analyze_content": "phân tích lại bằng chứng", "fetch_page": "đọc trang web", "web_search": "tìm trên web",
    "check_url_reputation": "kiểm tra độ an toàn của link", "expand_short_link": "mở link rút gọn",
    "check_official_domain": "đối chiếu tên miền chính chủ", "lookup_threat_intel": "tra danh sách đen",
    "check_bank_account": "tra số tài khoản", "check_market_price": "so giá thị trường",
    "parse_vietqr": "đọc mã VietQR", "find_place": "tra địa điểm trên Google Maps",
}


def _report(reasons: list[dict], a: CaseAssessment, tools_called: list[str]) -> str:
    out = ["### Lý do", ""]
    if reasons:
        out += ["| Nhận định | Trích từ bằng chứng |", "|---|---|"]
        out += [f"| {_cell(r['text'])} | «{_cell(r['quote'])}» |" for r in reasons]
    else:
        out.append("Chưa có lý do nào trích được nguyên văn từ bằng chứng, nên SafeGuard chưa thể kết luận chắc chắn.")
    if a.missing:
        out += ["", "### Cần kiểm chứng thêm", ""] + [f"- {_UNKNOWN.get(m, m)}" for m in a.missing]
    if tools_called:
        out += ["", f"_Đã tra cứu: {', '.join(dict.fromkeys(_TOOL_VI.get(t, t) for t in tools_called))}._"]
    return "\n".join(out)


def _locale_line(config: Config) -> str:
    if (config.language or "vi").lower() == "vi":
        return "\nLuôn trả lời bằng tiếng Việt, rõ ràng và ngắn gọn."
    return "\nAlways reply in English."


class Assistant:
    def __init__(self, config: Config, store: SessionStore, client=None,
                 resolver: Optional[Callable[[str], Any]] = None):
        self.config = config
        self.store = store
        self.client = client or make_client(config)
        self._resolver = resolver

    def available(self) -> bool:
        return bool(self.config.assistant.enable_assistant and self.client.available())

    def run(self, session_id: str, user_msg: str) -> Iterator[dict]:
        first = not any(m["role"] == "user" for m in self.store.get_messages(session_id))
        sess_row = self.store.connect().execute("SELECT titled FROM sessions WHERE id=?", (session_id,)).fetchone()
        already_titled = bool(sess_row and sess_row[0])
        answer = ""
        try:
            for ev in self._run(session_id, user_msg, self.config):
                if ev["type"] == "done":
                    answer = ev["content"]
                yield ev
            if first and answer and not already_titled:
                self._title(session_id, user_msg, answer)
        except Exception as exc:  # noqa: BLE001 — never raise into the SSE stream
            yield {"type": "error", "error": type(exc).__name__}

    def _title(self, session_id: str, user_msg: str, answer: str) -> None:
        title_msgs = [{"role": "system", "content": TITLE_PROMPT},
                      {"role": "user", "content": f"{user_msg[:800]}\n---\n{answer[:800]}"}]
        sig = inspect.signature(self.client.chat)
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        kwargs: dict[str, Any] = {}
        if "model" in sig.parameters or accepts_kw:
            kwargs["model"] = (
                getattr(self.config.assistant, "extract_model", None)
                if self.config.assistant.backend in ("openrouter", "openai")
                else None
            )
        if "max_tokens" in sig.parameters or accepts_kw:
            kwargs["max_tokens"] = 40
        res = self.client.chat(title_msgs, **kwargs)
        if not res.error and res.content:
            self.store.auto_title(session_id, res.content.strip().strip('"*#').splitlines()[0])

    def _run(self, session_id: str, user_msg: str, config: Config) -> Iterator[dict]:
        ac = config.assistant
        store = self.store
        store.add_message(session_id, "user", user_msg)

        messages: list[dict] = [{"role": "system", "content": EXPLAIN_PROMPT + _locale_line(config)}]
        assessment = yield from self._refresh_case(session_id, config)
        if assessment is not None and ac.verdict_mode == "agent" and ac.backend in ("openai", "openrouter"):
            yield from self._investigate(session_id, assessment, config)
            return
        if ac.memory_enabled:
            messages += build_memory(store, session_id)
        else:
            messages.append({"role": "user", "content": user_msg})
        if assessment is not None:
            yield {"type": "case", "assessment": assessment.model_dump(mode="json")}
            messages.insert(len(messages) - 1, self._case_context(assessment, store.get_attachments(session_id)))

        tools = enabled_tools(config)

        if not tools:
            yield from self._stream_answer(session_id, messages)
            return

        streamed = getattr(self.client, "streams_tools", False)
        for _ in range(max(1, ac.max_iterations)):
            yield {"type": "status", "stage": "thinking"}
            if streamed:
                result = yield from self._stream_round(messages, tools)
            else:
                result = self.client.chat(messages, tools=tools)
            if result.error:
                yield {"type": "error", "error": result.error}
                return
            content = result.content or ""
            store.add_message(session_id, "assistant", content, tool_calls=result.tool_calls or None)

            if not result.tool_calls:
                if not streamed:
                    yield {"type": "status", "stage": "answering"}
                    yield from self._emit_text(content)
                yield {"type": "done", "content": content}
                return

            messages.append({"role": "assistant", "content": content, "tool_calls": result.tool_calls})
            for call in result.tool_calls:
                name, arguments = call.get("name"), call.get("arguments", {})
                yield {"type": "status", "stage": "tool", "name": name}
                yield {"type": "tool_call", "name": name, "arguments": arguments}
                tool_result = call_tool(name, arguments, config, self._resolver)
                yield {"type": "tool_result", "name": name, "result": tool_result}
                content_str = json.dumps(tool_result)[:4000]
                store.add_message(session_id, "tool", content_str, tool_name=name)
                messages.append({"role": "tool", "content": content_str, "tool_call_id": call.get("id")})

        yield {"type": "status", "stage": "answering"}
        yield from self._stream_answer(session_id, messages)

    def _investigate(self, session_id: str, assessment: CaseAssessment, config: Config) -> Iterator[dict]:
        yield {"type": "status", "stage": "thinking"}
        try:
            result = yield from investigate(self.store, session_id, config)
        except Exception:  # noqa: BLE001
            result = None
        if result:
            grounded = [r for r in result["reasons"] if r["grounded"]]
            assessment = assessment.model_copy(update={
                "verdict": CaseVerdict(result["verdict"].lower()), "score": float(result["score"]),
                "summary": grounded[0]["text"] if grounded else assessment.summary})
            content = _report(grounded, assessment, result["tools_called"])
        else:
            content = ("Bộ điều tra AI đang lỗi nên kết luận trên thẻ là của bộ luật tự động. "
                       "Bạn thử hỏi lại sau ít phút.")
        yield {"type": "case", "assessment": assessment.model_dump(mode="json")}
        yield {"type": "status", "stage": "answering"}
        yield from self._emit_text(content)
        self.store.add_message(session_id, "assistant", content)
        yield {"type": "done", "content": content}

    def _stream_round(self, messages: list[dict], tools: list[dict]):
        result = ChatResult()
        for kind, payload in self.client.stream(messages, tools=tools):
            if kind == "token":
                yield {"type": "token", "text": payload}
            elif kind == "done":
                result = payload
            elif kind == "error":
                return ChatResult(error=payload)
        return result

    def _stream_answer(self, session_id: str, messages: list[dict]) -> Iterator[dict]:
        parts: list[str] = []
        result: Optional[ChatResult] = None
        for kind, payload in self.client.stream(messages):
            if kind == "token":
                parts.append(payload)
                yield {"type": "token", "text": payload}
            elif kind == "done":
                result = payload
            elif kind == "error":
                yield {"type": "error", "error": payload}
                return
        content = (result.content if result else "") or "".join(parts)
        self.store.add_message(session_id, "assistant", content)
        yield {"type": "done", "content": content}

    @staticmethod
    def _emit_text(text: str, size: int = 24) -> Iterator[dict]:
        for i in range(0, len(text or ""), size):
            yield {"type": "token", "text": text[i:i + size]}

    def _refresh_case(self, session_id: str, config: Config):
        hydrate_unread_urls(self.store, session_id, config)
        evidence = session_evidence(self.store, session_id)
        if not evidence:
            return None
        versions = self.store.get_facts(session_id)
        if not versions or set(versions[-1]["facts"]["based_on"]) != set(evidence):
            yield {"type": "status", "stage": "extracting"}
            extract_model = (
                (getattr(config.assistant, "extract_model", "") or config.assistant.model)
                if config.assistant.backend in ("openrouter", "openai")
                else config.assistant.model
            )
            try:
                extract_session(self.store, session_id, self.client, extract_model)
            except ValueError as exc:
                yield {"type": "status", "stage": "extract_failed", "detail": str(exc)}
        steps = case_steps(self.store, session_id, config)
        try:
            while True:
                yield {"type": "status", "stage": "assessing", "name": next(steps)}
        except StopIteration as stop:
            return CaseAssessment.model_validate_json(stop.value)

    def _case_context(self, a: CaseAssessment, attachments: list[dict]) -> dict:
        def _sev(f):
            return f.severity if isinstance(f.severity, str) else f.severity.value

        top = sorted((f for f in a.findings if _sev(f) != "info"),
                     key=lambda f: _SEV_RANK.get(_sev(f), 0), reverse=True)[:6]
        case = {
            "verdict": a.verdict if isinstance(a.verdict, str) else a.verdict.value,
            "summary": a.summary,
            "findings": [{"id": f.id, "severity": _sev(f), "title": f.title,
                          "quotes": [c["quote"] for c in f.evidence.get("facts", [])]} for f in top],
            "unknown_facts": [_UNKNOWN.get(m, m) for m in a.missing], "not_checked": a.not_checked,
            "facts_stale": a.facts_stale,
            "checks": [c.model_dump() for c in a.checks],
            "evidence": [{"artifact_id": x["artifact_id"], "file": x["filename"],
                          "text": (x.get("text") or "")[:1500]} for x in attachments],
        }
        body = json.dumps(case, ensure_ascii=False).replace("</case", "<\\/case")
        return {"role": "system", "content": f"<case>\n{body}\n</case>\n{LAYOUT_REMINDER}"}
