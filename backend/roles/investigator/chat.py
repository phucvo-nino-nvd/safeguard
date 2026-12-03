"""SafeGuard's buyer-protection assistant: a tool-calling chat loop over one purchase case.

A session is a case. Before every answer the code (not the model) brings the case up to date:
the extractor re-reads the evidence when it changed, and ``assess_case`` produces the verdict. That
verdict is sent to the UI as a ``case`` event and given to the model, which only *explains* it — it
cannot soften it, and no verdict means "safe". Streams UI events (``status`` / ``case`` / ``token`` /
``tool_call`` / ``tool_result`` / ``done`` / ``error``) and **never raises**.
"""

from __future__ import annotations

import inspect
import json
import os
from typing import Any, Callable, Iterator, Optional

import requests

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from roles.guardrail.main import case_steps, hydrate_unread_urls
from common.schema import CaseAssessment, CaseVerdict
from common.runtime import http_get, is_demo_settings_locked

from common import settings_store
from common.config import Config
from common.logging import get_logger
from roles.investigator.context import EXPLAIN_PROMPT, LAYOUT_REMINDER, TITLE_PROMPT
from common.schema import ChatResult
from common.llm import make_client
from roles.extractor.main import extract_session, session_evidence
from store.main import SessionStore, get_artifact, open_session_store
from roles.investigator.main import investigate
from roles.investigator.tools import call_tool, enabled_tools

log = get_logger("llm.assistant")

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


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
    """Steer the reply language without editing the frozen system prompt (appended per-run)."""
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
            log.debug("assistant run failed: %s", exc)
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
            messages += store.build_memory(session_id)  # includes the user turn we just stored
        else:
            messages.append({"role": "user", "content": user_msg})
        if assessment is not None:
            yield {"type": "case", "assessment": assessment.model_dump(mode="json")}
            messages.insert(len(messages) - 1, self._case_context(assessment, store.get_attachments(session_id)))

        tools = enabled_tools(config)

        # No tools available -> stream directly for a live token-by-token feel (plain chat).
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
        except Exception as exc:  # noqa: BLE001
            log.warning("investigator failed for %s: %s", session_id, exc)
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
        """Pure streaming turn (no tools): real token-by-token output."""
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
        """Replay a pre-computed answer as small token chunks for the typing effect."""
        for i in range(0, len(text or ""), size):
            yield {"type": "token", "text": text[i:i + size]}

    def _refresh_case(self, session_id: str, config: Config):
        """Re-extract when the evidence changed since the last facts version, then assess the case.

        Generator: yields status events, returns the CaseAssessment (None when there is no evidence).
        A failed extraction is reported and the case is assessed on the facts it already has.
        """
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
                log.debug("extraction failed: %s", exc)
                yield {"type": "status", "stage": "extract_failed", "detail": str(exc)}
        steps = case_steps(self.store, session_id, config)
        try:
            while True:
                yield {"type": "status", "stage": "assessing", "name": next(steps)}
        except StopIteration as stop:
            return CaseAssessment.model_validate_json(stop.value)

    def _case_context(self, a: CaseAssessment, attachments: list[dict]) -> dict:
        """System message carrying the code verdict. Quotes are seller/OCR text: fenced, untrusted."""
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

# --------------------------------------------------------------------------- #
# Endpoints: assistant chat/upload + runtime settings (ported from scop3/api/app.py)
# --------------------------------------------------------------------------- #
router = APIRouter(tags=["explainer"])

@router.get("/assistant/status")
def assistant_status() -> JSONResponse:
    cfg = settings_store.effective()
    ac = cfg.assistant
    try:
        available = Assistant(cfg, SessionStore(cfg)).available()
    except Exception:  # noqa: BLE001
        available = False
    return JSONResponse({
        "enabled": ac.enable_assistant, "available": available,
        "backend": ac.backend, "model": ac.model, "vision_model": ac.vision_model,
        "permissions": {"allow_network": ac.allow_network, "allow_web_search": ac.allow_web_search,
                        "allow_web_fetch": ac.allow_web_fetch,
                        "allow_cloud_ocr": ac.allow_cloud_ocr, "memory_enabled": ac.memory_enabled},
        "datalab_key": bool(os.environ.get("DATALAB_API_KEY")),
        "settings_locked": is_demo_settings_locked(),
        "allowed_tools": ac.allowed_tools,
        "effective_tools": [t["name"] for t in enabled_tools(cfg)],
    })


@router.post("/assistant/chat")
async def assistant_chat(request: Request):
    try:
        body = await request.json()
    except ValueError as exc:  # JSONDecodeError subclasses ValueError
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    session_id = body.get("session_id")
    message = body.get("message", "")
    if not session_id or not message:
        raise HTTPException(status_code=400, detail="session_id and message required")
    store = open_session_store()
    if store.get_session(session_id) is None:
        store.close()
        raise HTTPException(status_code=404, detail="unknown session")
    assistant = Assistant(settings_store.effective(), store, resolver=get_artifact)
    if not assistant.available():
        store.close()
        raise HTTPException(status_code=501, detail="assistant disabled or unavailable")
    edit_turn = body.get("edit_turn")
    if type(edit_turn) is int and edit_turn >= 0:
        store.truncate_turn(session_id, edit_turn)

    def gen():
        try:
            for event in assistant.run(session_id, message):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:  # noqa: BLE001 — a mid-stream failure must not hang the client
            yield f"data: {json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            yield "data: [DONE]\n\n"  # always terminate the SSE stream
            store.close()

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.get("/settings")
def get_settings() -> JSONResponse:
    cfg = settings_store.saved()
    return JSONResponse({"assistant": settings_store.effective_assistant(cfg), "language": cfg.language})


@router.patch("/settings")
async def patch_settings(request: Request) -> JSONResponse:
    if is_demo_settings_locked():
        raise HTTPException(status_code=403, detail="Cài đặt toàn cục đang khóa trên bản demo công khai.")
    try:
        body = await request.json()
    except ValueError as exc:  # JSONDecodeError subclasses ValueError
        raise HTTPException(status_code=400, detail="request body must be valid JSON") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    patch = dict(body["assistant"]) if isinstance(body.get("assistant"), dict) else dict(body)
    if "language" in body:  # accept a top-level language sibling to the assistant block
        patch["language"] = body["language"]
    try:
        effective = settings_store.save_overrides(settings_store.CONFIG, patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — validation/type error
        raise HTTPException(status_code=422, detail=f"invalid settings: {exc}") from exc
    settings_store.reload()
    return JSONResponse({"assistant": effective, "language": settings_store.effective().language})


_OLLAMA_CHAT_PREFS = ("qwen3.5", "llama3.1", "qwen3", "qwen2.5", "llama3", "gemma", "mistral")
_OLLAMA_VISION_PREFS = ("vision", "-vl", "llava", "minicpm-v", "qwen3.5", "qwen2.5vl", "qwen2.5-vl", "gemma3", "moondream")


def _pick_ollama_recommendations(models: list[str]) -> tuple[str | None, str | None]:
    """Pick preferred chat and vision model names from available Ollama tags."""
    if not models:
        return None, None
    non_embed = [m for m in models if "embed" not in m.lower()]
    rec_model: str | None = None
    for sub in _OLLAMA_CHAT_PREFS:
        match = next((m for m in non_embed if sub in m.lower()), None)
        if match:
            rec_model = match
            break
    if rec_model is None:
        rec_model = non_embed[0] if non_embed else models[0]

    rec_vision: str | None = None
    for sub in _OLLAMA_VISION_PREFS:
        match = next((m for m in non_embed if sub in m.lower()), None)
        if match:
            rec_vision = match
            break
    if rec_vision is None:
        rec_vision = rec_model
    return rec_model, rec_vision


@router.get("/settings/ollama-models")
def get_ollama_models() -> JSONResponse:
    cfg = settings_store.effective()
    base_url = (
        cfg.assistant.base_url
        if cfg.assistant.backend == "ollama" and cfg.assistant.base_url
        else "http://localhost:11434"
    ).rstrip("/")
    try:
        resp = http_get(f"{base_url}/api/tags", timeout=2.0)
        if resp.status_code != 200:
            return JSONResponse({
                "reachable": False,
                "base_url": base_url,
                "models": [],
                "recommended_model": None,
                "recommended_vision_model": None,
            })
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("unexpected /api/tags payload")
        models = [
            m["name"]
            for m in data.get("models", [])
            if isinstance(m, dict) and m.get("name")
        ]
    except (requests.RequestException, ValueError):
        return JSONResponse({
            "reachable": False,
            "base_url": base_url,
            "models": [],
            "recommended_model": None,
            "recommended_vision_model": None,
        })
    rec_model, rec_vision = _pick_ollama_recommendations(models)
    return JSONResponse({
        "reachable": True,
        "base_url": base_url,
        "models": models,
        "recommended_model": rec_model,
        "recommended_vision_model": rec_vision,
    })

