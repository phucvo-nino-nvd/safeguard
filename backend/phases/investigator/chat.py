from __future__ import annotations

import json
from typing import Any, Callable, Iterator, Optional

from phases.investigator.assessment import hydrate_unread_urls
from common.schema import CaseAssessment

from common.config import Config
from phases.investigator.context import CASE_REPLY_PROMPT, EXPLAIN_PROMPT, TITLE_PROMPT
from common.schema import ChatResult
from common.llm import PROVIDERS, LlmClient
from phases.extractor.main import extract_session, session_evidence
from common.store.main import SessionStore
from phases.investigator.main import case_steps
from phases.investigator.tools.main import call_tool, enabled_tools
from phases.investigator.verifier import _has_target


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
        note = "Bằng chứng đính kèm trong <case>: " + ", ".join(
            f"{a['artifact_id']} ({a['kind']}: {a['filename']})" for a in attachments
        )
        out.insert(0, {"role": "system", "content": note})
    return out


def _locale_line(config: Config) -> str:
    if (config.language or "vi").lower() == "vi":
        return "\nLuôn trả lời bằng tiếng Việt, rõ ràng và ngắn gọn."
    return "\nLuôn trả lời bằng tiếng Anh."


class Assistant:
    def __init__(self, config: Config, store: SessionStore, client=None,
                 resolver: Optional[Callable[[str], Any]] = None):
        self.config = config
        self.store = store
        self.client = client or LlmClient(config)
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
        model = self.config.assistant.extract_model if self.config.assistant.backend in PROVIDERS else None
        res = self.client.chat(title_msgs, model=model, max_tokens=40)
        if not res.error and res.content:
            self.store.auto_title(session_id, res.content.strip().strip('"*#').splitlines()[0])

    def _run(self, session_id: str, user_msg: str, config: Config) -> Iterator[dict]:
        ac = config.assistant
        store = self.store
        message_id = store.add_message(session_id, "user", user_msg)
        yield {"type": "turn", "message_id": message_id}

        assessment = yield from self._refresh_case(session_id, config)
        if assessment is not None:
            yield from self._answer_case(session_id, user_msg, assessment)
            return
        messages = [{"role": "system", "content": EXPLAIN_PROMPT + _locale_line(config)}]
        if ac.memory_enabled:
            messages += build_memory(store, session_id)
        else:
            messages.append({"role": "user", "content": user_msg})

        tools = enabled_tools(config)

        if not tools:
            yield from self._stream_answer(session_id, messages)
            return

        for _ in range(max(1, ac.max_iterations)):
            yield {"type": "status", "stage": "thinking"}
            result = yield from self._stream_round(messages, tools)
            if result.error:
                yield {"type": "error", "error": result.error}
                return
            content = result.content or ""
            store.add_message(session_id, "assistant", content, tool_calls=result.tool_calls or None)

            if not result.tool_calls:
                yield {"type": "done", "content": content}
                return

            messages.append({"role": "assistant", "content": content, "tool_calls": result.tool_calls})
            for call in result.tool_calls:
                name, arguments = call.get("name"), call.get("arguments", {})
                yield {"type": "status", "stage": "tool", "name": name}
                yield {"type": "tool_call", "name": name, "arguments": arguments, "call_id": call.get("id")}
                if name == "phish_agent" and not _has_target({"name": name, "args": arguments}, user_msg):
                    tool_result = {"status": "not_checked", "detail": "Cần URL có trong tin nhắn"}
                else:
                    tool_result = call_tool(name, arguments, config, self._resolver)
                yield {"type": "tool_result", "name": name, "result": tool_result, "call_id": call.get("id")}
                content_str = json.dumps(tool_result)[:4000]
                store.add_message(session_id, "tool", content_str, tool_name=name)
                messages.append({"role": "tool", "content": content_str, "tool_call_id": call.get("id")})

        yield {"type": "status", "stage": "answering"}
        yield from self._stream_answer(session_id, messages)

    def _answer_case(self, session_id: str, question: str, assessment: CaseAssessment) -> Iterator[dict]:
        yield {"type": "case", "assessment": assessment.model_dump(mode="json")}
        if assessment.agent is None:
            yield {"type": "error", "error": "Chưa nhận được kết quả từ agent điều tra."}
            return

        context = assessment.model_dump(include={
            "verdict": True, "agent": True, "missing": True,
            "reasons": {"__all__": {"finding_id", "severity", "where"}},
            "checks": {"__all__": {"target", "check", "status", "detail", "evidence_ids"}},
        }, exclude_none=True)
        context["evidence"] = [
            {"number": i, "id": att["artifact_id"], "excerpt": (att["text"] or "")[:4000]}
            for i, att in enumerate(self.store.get_attachments(session_id), 1)
        ]
        messages = [
            {"role": "system", "content": CASE_REPLY_PROMPT + _locale_line(self.config)},
            {"role": "user", "content": json.dumps(context, ensure_ascii=False)},
        ]
        if self.config.assistant.memory_enabled:
            messages += [{"role": m["role"], "content": m["content"]} for m in self.store.get_messages(session_id)[:-1][-16:]
                         if m["role"] in ("user", "assistant") and m["content"] and not m.get("tool_calls")]
        messages.append({"role": "user", "content": question})
        yield {"type": "status", "stage": "answering"}
        yield from self._stream_answer(session_id, messages, max_retries=self.config.assistant.investigator_max_retries)

    def _stream_round(self, messages: list[dict], tools: Optional[list[dict]] = None, *, max_retries: int = 0):
        parts: list[str] = []
        result = ChatResult()
        for kind, payload in self.client.stream(messages, tools=tools, max_retries=max_retries):
            if kind == "token":
                parts.append(payload)
                yield {"type": "token", "text": payload}
            elif kind == "done":
                result = payload
            elif kind == "error":
                return ChatResult(error=payload)
        if not result.content and parts:
            result.content = "".join(parts)
        return result

    def _stream_answer(self, session_id: str, messages: list[dict], *, max_retries: int = 0) -> Iterator[dict]:
        result = yield from self._stream_round(messages, max_retries=max_retries)
        if result.error:
            yield {"type": "error", "error": result.error}
            return
        content = result.content
        if not content.strip():
            yield {"type": "error", "error": "Agent chưa trả về nội dung."}
            return
        self.store.add_message(session_id, "assistant", content)
        yield {"type": "done", "content": content}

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
                if config.assistant.backend in PROVIDERS
                else config.assistant.model
            )
            try:
                extract_session(self.store, session_id, self.client, extract_model)
            except ValueError as exc:
                yield {"type": "status", "stage": "extract_failed", "detail": str(exc)}
        return CaseAssessment.model_validate_json((yield from case_steps(self.store, session_id, config)))
