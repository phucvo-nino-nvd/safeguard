"""Local-LLM chat client: multi-turn, vision, tool-calling, streaming.

Talks to Ollama ``/api/chat``
(which carries ``messages``, base64 ``images`` for vision, and ``tools`` for function-calling)
and OpenAI-compatible ``/chat/completions``. Every failure is caught and surfaced as
``ChatResult(error=...)`` — the assistant never crashes on a model/network problem.

A :class:`MockLlmClient` (``backend='mock'``) makes the whole agent loop, tools, sessions and API
testable with no Ollama/GPU: it replays a scripted list of :class:`ChatResult` and records the
``images``/``messages`` it was handed so tests can assert prompts and vision behaviour.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Iterator, Optional

import requests

from common.runtime import detect_image_mime, http_post, http_post_local

_ORIG_HTTP_POST = http_post
from core.config import Config
from core.logging import get_logger
from core.masking import Masker
from core.settings_store import is_loopback_url
from investigator.schema import ChatResult

log = get_logger("llm.client")

# OpenAI-compatible remote backends: chat-completions URL. Both send case text off the machine.
_REMOTE_URL = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
}
_REMOTE_BLOCKED = "Mô hình từ xa đang tắt: hãy bật kết nối mạng trong Cài đặt và thiết lập API key tương ứng."


def make_client(config: Config):
    """Return the client for the configured backend (``mock`` -> MockLlmClient)."""
    return MockLlmClient(config) if config.assistant.backend == "mock" else LlmClient(config)


def _format_client_error(exc: Exception, *, backend: str, model: str, base_url: str, timeout: float) -> str:
    """Return a concise, actionable diagnostic message for LLM transport failures."""
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        resp = exc.response
        status = resp.status_code
        detail = ""
        try:
            body = resp.json()
            if isinstance(body, dict) and "error" in body:
                err = body["error"]
                if isinstance(err, dict):
                    detail = str(err.get("message") or "").strip()
                elif isinstance(err, str):
                    detail = err.strip()
                elif err is not None:
                    detail = str(err).strip()
        except Exception:  # noqa: BLE001 — non-JSON HTTP error body
            detail = ""
        if not detail:
            detail = (getattr(resp, "text", "") or "").strip()[:240]
        if backend == "ollama" and status == 404 and ("not found" in detail.lower() or "model" in detail.lower()):
            return (
                f"Ollama HTTP 404 (HTTPError): Không tìm thấy model '{model}'. "
                f"Hãy chạy 'ollama pull {model}' hoặc chọn model đang có (ví dụ qwen3.5:4b) trong Cài đặt."
            )
        base = f"HTTP {status} ({type(exc).__name__}, {backend}/{model})"
        return f"{base}: {detail}" if detail else base
    if isinstance(exc, requests.ConnectionError):
        if backend == "ollama":
            return (
                f"Không kết nối được Ollama tại {base_url or 'http://localhost:11434'} (ConnectionError). "
                "Hãy bật Ollama ('ollama serve') hoặc kiểm tra Base URL trong Cài đặt."
            )
        return f"Không kết nối được API LLM tại {base_url or backend} (ConnectionError)."
    if isinstance(exc, requests.Timeout):
        return (
            f"LLM ({backend}/{model}) quá thời gian chờ {timeout:g}s (Timeout). "
            "Nếu dùng model local lớn, hãy thử lại sau khi model đã nạp xong."
        )
    msg = str(exc).strip()
    return f"{type(exc).__name__}: {msg[:180]}" if msg else type(exc).__name__


# --------------------------------------------------------------------------- #
class LlmClient:
    def __init__(self, config: Config):
        self.ac = config.assistant
        self.streams_tools = self.ac.backend in _REMOTE_URL

    def available(self) -> bool:
        if self.ac.backend in _REMOTE_URL:  # remote: needs its key AND the network opt-in
            return bool(self.ac.allow_network and self._remote_key())
        return bool(self.ac.base_url) and (self.ac.allow_network or is_loopback_url(self.ac.base_url))

    def _unavailable_error(self) -> str:
        if self.ac.backend in _REMOTE_URL:
            return _REMOTE_BLOCKED
        if not self.ac.base_url:
            return "Chưa cấu hình Base URL cho Ollama trong Cài đặt."
        return "Kết nối tới Ollama ngoài máy (non-loopback) đang bị chặn khi tắt kết nối mạng trong Cài đặt."

    # -- non-streaming -------------------------------------------------------
    def chat(self, messages: list[dict], *, images: Optional[list[str]] = None,
             tools: Optional[list[dict]] = None, json_schema: Optional[dict] = None,
             model: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        """``json_schema`` constrains the reply to JSON matching it (structured output)."""
        if not self.available():
            return ChatResult(error=self._unavailable_error())
        m = Masker()
        messages = m.mask_messages(messages)
        extra: dict[str, Any] = {}
        if model is not None:
            extra["model_override"] = model
        if max_tokens is not None:
            extra["max_tokens"] = max_tokens
        try:
            if self.ac.backend in _REMOTE_URL:
                res = self._openai_chat(messages, images, tools, json_schema, **extra)
            else:
                res = self._ollama_chat(messages, images, tools, json_schema, **extra)
        except Exception as exc:  # noqa: BLE001 — never raise into the assistant
            err = _format_client_error(
                exc,
                backend=self.ac.backend,
                model=(model or self._model_for(images)),
                base_url=self.ac.base_url,
                timeout=self.ac.timeout,
            )
            log.warning("chat failed: %s", err)
            return ChatResult(error=err)
        return ChatResult(content=m.unmask(res.content), tool_calls=m.unmask_any(res.tool_calls), error=res.error)

    # -- streaming -----------------------------------------------------------
    def stream(self, messages: list[dict], *, images: Optional[list[str]] = None,
               tools: Optional[list[dict]] = None, model: Optional[str] = None,
               max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        if not self.available():
            yield ("error", self._unavailable_error())
            return
        m = Masker()
        messages = m.mask_messages(messages)
        extra: dict[str, Any] = {}
        if model is not None:
            extra["model_override"] = model
        if max_tokens is not None:
            extra["max_tokens"] = max_tokens
        try:
            if self.ac.backend in _REMOTE_URL:
                inner = self._openai_stream(messages, images, tools, **extra)
            else:
                inner = self._ollama_stream(messages, images, **extra)
            yield from _unmask_stream(inner, m)
        except Exception as exc:  # noqa: BLE001
            err = _format_client_error(
                exc,
                backend=self.ac.backend,
                model=(model or self._model_for(images)),
                base_url=self.ac.base_url,
                timeout=self.ac.timeout,
            )
            log.warning("stream failed: %s", err)
            yield ("error", err)

    # -- Ollama --------------------------------------------------------------
    def _ollama_payload(self, messages, images, tools, stream: bool, json_schema=None,
                        *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> dict:
        msgs = _attach_images(list(messages), images)
        model = self._model_for(images, model_override=model_override)
        payload: dict[str, Any] = {
            "model": model,
            "messages": msgs,
            "stream": stream,
            "options": {
                "temperature": self.ac.temperature,
                "num_ctx": self.ac.num_ctx,
                "num_predict": max_tokens or 1600,
            },
        }
        if model.lower().startswith(("qwen3", "deepseek-r1", "qwq")):
            payload["think"] = False
        if tools:
            # Ollama needs the OpenAI-style envelope; a bare {name,description,parameters} makes it
            # bind an EMPTY tool name, which then gets dropped and the tool never runs.
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["format"] = json_schema  # Ollama structured outputs
        return payload

    def _post_for_local(self, url: str, **kwargs: Any) -> requests.Response:
        if not self.ac.allow_network and http_post is _ORIG_HTTP_POST:
            return http_post_local(url, **kwargs)
        return http_post(url, **kwargs)

    def _ollama_chat(self, messages, images, tools, json_schema=None,
                     *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        r = self._post_for_local(
            f"{self.ac.base_url}/api/chat",
            json=self._ollama_payload(messages, images, tools, stream=False,
                                      json_schema=json_schema,
                                      model_override=model_override, max_tokens=max_tokens),
            timeout=self.ac.timeout,
        )
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {}) or {}
        return ChatResult(content=msg.get("content", "") or "",
                          tool_calls=_norm_tool_calls(msg.get("tool_calls")))

    def _ollama_stream(self, messages, images,
                       *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        content = []
        saw_done = False
        with self._post_for_local(
            f"{self.ac.base_url}/api/chat",
            json=self._ollama_payload(messages, images, None, stream=True,
                                      model_override=model_override, max_tokens=max_tokens),
            timeout=self.ac.timeout,
            stream=True,
        ) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if not line:
                    continue
                chunk = json.loads(line.decode("utf-8", "replace"))
                if chunk.get("error"):
                    yield ("error", str(chunk["error"]).strip() or "Lỗi từ Ollama")
                    return
                msg = chunk.get("message", {}) or {}
                if msg.get("content"):
                    content.append(msg["content"])
                    yield ("token", msg["content"])
                if chunk.get("done"):
                    saw_done = True
                    break
        if not saw_done:
            yield ("error", "Kết nối tới Ollama bị ngắt giữa chừng trước khi trả lời xong.")
            return
        yield ("done", ChatResult(content="".join(content)))

    # -- OpenAI --------------------------------------------------------------
    def _remote_key(self) -> Optional[str]:
        return os.environ.get("OPENROUTER_API_KEY") if self.ac.backend == "openrouter" else os.environ.get("OPENAI_API_KEY")

    def _openai_headers(self) -> dict:
        return {"Authorization": f"Bearer {self._remote_key()}", "Content-Type": "application/json"}

    def _openai_payload(self, messages, images, tools, stream: bool, json_schema=None,
                        *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> dict:
        msgs = _openai_attach_images(_openai_tool_messages(messages), images)
        model = self._model_for(images, model_override=model_override)
        payload: dict[str, Any] = {
            "model": model,
            "messages": msgs,
            "temperature": self.ac.temperature,
            "max_tokens": max_tokens or 1600,
            "stream": stream,
        }
        if tools:
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "reply", "schema": json_schema}}
        return payload

    def _openai_chat(self, messages, images, tools, json_schema=None,
                     *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        r = http_post(_REMOTE_URL[self.ac.backend], headers=self._openai_headers(),
                      json=self._openai_payload(messages, images, tools, stream=False,
                                                json_schema=json_schema,
                                                model_override=model_override, max_tokens=max_tokens),
                      timeout=self.ac.timeout)
        r.raise_for_status()
        data = r.json()
        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict) or not isinstance(choices[0].get("message"), dict):
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                detail = str(err.get("message") or err.get("code") or err).strip()
            elif err is not None:
                detail = str(err).strip()
            else:
                detail = "Phản hồi từ API LLM không có dữ liệu choices"
            return ChatResult(error=detail or "Phản hồi từ API LLM không hợp lệ")
        msg = choices[0]["message"]
        return ChatResult(content=msg.get("content") or "",
                          tool_calls=_norm_tool_calls(msg.get("tool_calls")))

    def _openai_stream(self, messages, images, tools=None,
                       *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        content = []
        calls: dict[int, dict] = {}
        saw_terminal = False
        with http_post(_REMOTE_URL[self.ac.backend], headers=self._openai_headers(),
                       json=self._openai_payload(messages, images, tools, stream=True,
                                                 model_override=model_override, max_tokens=max_tokens),
                       timeout=self.ac.timeout, stream=True) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if not line or not line.startswith(b"data: "):
                    continue
                body = line[6:].decode("utf-8", "replace")
                if body.strip() == "[DONE]":
                    saw_terminal = True
                    break
                try:
                    obj = json.loads(body)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                if obj.get("error"):
                    err = obj["error"]
                    if isinstance(err, dict):
                        detail = str(err.get("message") or err.get("code") or err).strip()
                    else:
                        detail = str(err).strip()
                    yield ("done", ChatResult(error=detail or "Lỗi từ API LLM"))
                    return
                choices = obj.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    continue
                if choices[0].get("finish_reason"):
                    saw_terminal = True
                delta = choices[0].get("delta") or {}
                if not isinstance(delta, dict):
                    continue
                if delta.get("content"):
                    content.append(delta["content"])
                    yield ("token", delta["content"])
                for tc in delta.get("tool_calls") or []:
                    c = calls.setdefault(tc.get("index", 0), {"function": {"name": "", "arguments": ""}})
                    if tc.get("id"):
                        c["id"] = tc["id"]
                    fn = tc.get("function") or {}
                    c["function"]["name"] += fn.get("name") or ""
                    c["function"]["arguments"] += fn.get("arguments") or ""
        if not saw_terminal:
            yield ("done", ChatResult(error="Kết nối tới API LLM bị ngắt giữa chừng trước khi trả lời xong."))
            return
        yield ("done", ChatResult(content="".join(content),
                                  tool_calls=_norm_tool_calls([calls[i] for i in sorted(calls)])))

    def _model_for(self, images, model_override: Optional[str] = None) -> str:
        if images:
            if self.ac.backend in _REMOTE_URL:
                return self.ac.cloud_vision_model or self.ac.model
            return self.ac.vision_model or self.ac.model
        return model_override or self.ac.model


# --------------------------------------------------------------------------- #
class MockLlmClient:
    """Scriptable, offline client for tests. Replays ``script`` (a list of ChatResult)."""

    def __init__(self, config: Config, script: Optional[list[ChatResult]] = None):
        self.script: list[ChatResult] = list(script or [])
        self.calls = 0
        self.last_images: Optional[list[str]] = None
        self.last_messages: Optional[list[dict]] = None
        self.last_json_schema: Optional[dict] = None
        self.last_model: Optional[str] = None
        self.last_max_tokens: Optional[int] = None
        self.history: list[tuple[Optional[list[str]], list[dict]]] = []
        self.model_history: list[tuple[Optional[str], Optional[int]]] = []
        self.streams_tools = True

    def available(self) -> bool:
        return True

    def _next(self, images, messages) -> ChatResult:
        self.last_images, self.last_messages = images, messages
        self.history.append((images, messages))
        if self.calls < len(self.script):
            res = self.script[self.calls]
        else:
            res = ChatResult(content="(mock: no more scripted responses)")
        self.calls += 1
        return res

    def chat(self, messages, *, images=None, tools=None, json_schema=None,
             model: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        self.last_json_schema = json_schema
        self.last_model = model
        self.last_max_tokens = max_tokens
        self.model_history.append((model, max_tokens))
        return self._next(images, messages)

    def stream(self, messages, *, images=None, tools=None,
               model: Optional[str] = None, max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        self.last_model = model
        self.last_max_tokens = max_tokens
        self.model_history.append((model, max_tokens))
        res = self._next(images, messages)
        if res.error:
            yield ("error", res.error)
            return
        for ch in res.content:
            yield ("token", ch)
        yield ("done", res)


# --------------------------------------------------------------------------- #
def _unmask_stream(chunks: Iterator[tuple[str, Any]], m: Masker) -> Iterator[tuple[str, Any]]:
    buf = ""
    for kind, payload in chunks:
        if kind == "token":
            buf += payload
            cut = buf.rfind("[")
            if cut == -1 or "]" in buf[cut:] or len(buf) - cut > 24:
                cut = len(buf)
            if cut:
                yield ("token", m.unmask(buf[:cut]))
                buf = buf[cut:]
            continue
        if buf:
            yield ("token", m.unmask(buf))
            buf = ""
        if kind == "done":
            payload = ChatResult(content=m.unmask(payload.content), tool_calls=m.unmask_any(payload.tool_calls),
                                 error=payload.error)
        yield (kind, payload)
    if buf:
        yield ("token", m.unmask(buf))


def _attach_images(messages: list[dict], images: Optional[list[str]]) -> list[dict]:
    """Ollama: attach base64 images to the last user message (a copy)."""
    if not images:
        return messages
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            m["images"] = list(images)
            break
    return out


def _b64_image_mime(b64_str: str) -> str:
    """Detect image MIME from a base64-encoded image header."""
    try:
        head = base64.b64decode(b64_str[:64] + "===", validate=False)
        return detect_image_mime(head)
    except Exception:  # noqa: BLE001
        return "image/png"


def _openai_attach_images(messages: list[dict], images: Optional[list[str]]) -> list[dict]:
    """OpenAI: turn the last user message into multimodal content parts."""
    if not images:
        return messages
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            parts = [{"type": "text", "text": m.get("content", "")}]
            parts += [{"type": "image_url", "image_url": {"url": f"data:{_b64_image_mime(b)};base64,{b}"}}
                      for b in images]
            m["content"] = parts
            break
    return out


def _openai_tool_messages(messages: list[dict]) -> list[dict]:
    """Internal tool history -> OpenAI wire format.

    We keep tool calls normalised as ``{name, arguments: dict, id}``; OpenAI-compatible APIs reject
    that (they want ``{id, type, function: {name, arguments: str}}`` and a ``tool_call_id`` on
    every tool reply), so translate here. Tool replies without an id take the pending ones in order;
    orphaned tool replies without any matching pending call are skipped.
    """
    out: list[dict] = []
    pending: list[str] = []
    for m in messages:
        m = dict(m)
        if m.get("role") == "assistant" and m.get("tool_calls"):
            calls = [{"id": c.get("id") or f"call_{i}", "type": "function",
                      "function": {"name": c.get("name"), "arguments": json.dumps(c.get("arguments") or {})}}
                     for i, c in enumerate(m["tool_calls"])]
            m["tool_calls"] = calls
            pending = [c["id"] for c in calls]
        elif m.get("role") == "tool":
            tid = m.get("tool_call_id") or (pending.pop(0) if pending else None)
            if not tid:
                continue
            m["tool_call_id"] = tid
        out.append(m)
    return out


def _norm_tool_calls(raw: Any) -> list[dict[str, Any]]:
    """Normalise Ollama/OpenAI tool calls to ``[{name, arguments(dict), id}]``."""
    out: list[dict[str, Any]] = []
    for i, call in enumerate(raw or []):
        fn = call.get("function", call) if isinstance(call, dict) else {}
        name = fn.get("name")
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args) if args.strip() else {}
            except json.JSONDecodeError:
                args = {}
        if name:
            out.append({"name": name, "arguments": args if isinstance(args, dict) else {},
                        "id": call.get("id", f"call_{i}") if isinstance(call, dict) else f"call_{i}"})
    return out
