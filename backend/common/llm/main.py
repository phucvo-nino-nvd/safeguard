from __future__ import annotations

import json
import time
from typing import Any, Iterator, Optional

import requests

from common.config import Config
from common.llm.internet import InternetClient
from common.masking import Masker
from common.schema import ChatResult


_NO_KEY = "LLM API key missing: set OPENROUTER_API_KEY or OPENAI_API_KEY"


class LlmClient:
    def __init__(self, config: Config):
        self.ac = config.assistant
        self.provider = InternetClient(config)

    def available(self) -> bool:
        return self.provider.available()

    def chat(self, messages: list[dict], *, images: Optional[list[str]] = None,
             tools: Optional[list[dict]] = None, json_schema: Optional[dict] = None,
             model: Optional[str] = None, max_tokens: Optional[int] = None,
             temperature: Optional[float] = None) -> ChatResult:
        if not self.available():
            return ChatResult(error=_NO_KEY)
        m = Masker()
        messages = m.mask_messages(messages)
        try:
            res = self.provider.chat(messages, images, tools, json_schema, model_override=model,
                                     max_tokens=max_tokens, temperature=temperature)
        except Exception as exc:  # noqa: BLE001
            err = self._error(exc, model, images)
            return ChatResult(error=err)
        return ChatResult(content=m.unmask(res.content), tool_calls=m.unmask_any(_norm_tool_calls(res.tool_calls)),
                          error=res.error)

    def stream(self, messages: list[dict], *, images: Optional[list[str]] = None,
               tools: Optional[list[dict]] = None, model: Optional[str] = None,
               max_tokens: Optional[int] = None, max_retries: int = 0) -> Iterator[tuple[str, Any]]:
        if not self.available():
            yield ("error", _NO_KEY)
            return
        m = Masker()
        messages = m.mask_messages(messages)
        for attempt in range(max_retries + 1):
            started = False
            try:
                chunks = self.provider.stream(messages, images, tools, model_override=model, max_tokens=max_tokens)
                for event in _unmask_stream(chunks, m):
                    started = True
                    yield event
                return
            except Exception as exc:  # noqa: BLE001
                transient = isinstance(exc, (requests.ConnectionError, requests.Timeout))
                if isinstance(exc, requests.HTTPError) and exc.response is not None:
                    status = exc.response.status_code
                    transient = status in (408, 409, 429) or status >= 500
                if started or not transient or attempt == max_retries:
                    yield ("error", self._error(exc, model, images))
                    return
                time.sleep(min(2 ** attempt, 8))

    def _error(self, exc: Exception, model: Optional[str], images) -> str:
        return _format_client_error(exc, backend=self.ac.backend, model=model or self.provider.model_for(images),
                                    timeout=self.ac.timeout)


def _format_client_error(exc: Exception, *, backend: str, model: str, timeout: float) -> str:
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
        base = f"HTTP {status} ({type(exc).__name__}, {backend}/{model})"
        return f"{base}: {detail}" if detail else base
    if isinstance(exc, requests.ConnectionError):
        return f"Không kết nối được API LLM ({backend}) (ConnectionError)."
    if isinstance(exc, requests.Timeout):
        return f"LLM ({backend}/{model}) quá thời gian chờ {timeout:g}s (Timeout)."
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
