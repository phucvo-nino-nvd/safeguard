from __future__ import annotations

import json
from typing import Any, Iterator, Optional

import requests

from common.config import Config
from common.llm.internet import PROVIDERS, InternetClient
from common.llm.local import LocalClient
from common.masking import Masker
from common.schema import ChatResult


_REMOTE_BLOCKED = "remote model off: enable network access in Settings and set its API key"


def make_client(config: Config):
    return LlmClient(config)


class LlmClient:
    def __init__(self, config: Config):
        self.ac = config.assistant
        self.remote = self.ac.backend in PROVIDERS
        self.provider = InternetClient(config) if self.remote else LocalClient(config)
        self.streams_tools = self.remote

    def available(self) -> bool:
        return self.provider.available()

    def chat(self, messages: list[dict], *, images: Optional[list[str]] = None,
             tools: Optional[list[dict]] = None, json_schema: Optional[dict] = None,
             model: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        if self.remote and not self.available():
            return ChatResult(error=_REMOTE_BLOCKED)
        m = Masker()
        messages = m.mask_messages(messages)
        try:
            res = self.provider.chat(messages, images, tools, json_schema, **_extra(model, max_tokens))
        except Exception as exc:  # noqa: BLE001
            err = self._error(exc, model, images)
            return ChatResult(error=err)
        return ChatResult(content=m.unmask(res.content), tool_calls=m.unmask_any(_norm_tool_calls(res.tool_calls)),
                          error=res.error)

    def stream(self, messages: list[dict], *, images: Optional[list[str]] = None,
               tools: Optional[list[dict]] = None, model: Optional[str] = None,
               max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        if self.remote and not self.available():
            yield ("error", _REMOTE_BLOCKED)
            return
        m = Masker()
        messages = m.mask_messages(messages)
        try:
            yield from _unmask_stream(self.provider.stream(messages, images, tools, **_extra(model, max_tokens)), m)
        except Exception as exc:  # noqa: BLE001
            err = self._error(exc, model, images)
            yield ("error", err)

    def _error(self, exc: Exception, model: Optional[str], images) -> str:
        return _format_client_error(exc, backend=self.ac.backend, model=model or self.provider.model_for(images),
                                    base_url=self.ac.base_url, timeout=self.ac.timeout)


def _extra(model: Optional[str], max_tokens: Optional[int]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if model is not None:
        extra["model_override"] = model
    if max_tokens is not None:
        extra["max_tokens"] = max_tokens
    return extra


def _format_client_error(exc: Exception, *, backend: str, model: str, base_url: str, timeout: float) -> str:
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
        except Exception:  # noqa: BLE001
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
            payload = ChatResult(content=m.unmask(payload.content),
                                 tool_calls=m.unmask_any(_norm_tool_calls(payload.tool_calls)), error=payload.error)
        yield (kind, payload)
    if buf:
        yield ("token", m.unmask(buf))


def _norm_tool_calls(raw: Any) -> list[dict[str, Any]]:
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
