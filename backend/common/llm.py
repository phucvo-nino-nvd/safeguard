from __future__ import annotations

import base64
import json
import os
import time
from typing import Any, Iterator, Optional

import requests

from common.config import AssistantConfig, Config
from common.masking import Masker
from common.runtime import detect_image_mime, http_post
from common.schema import ChatResult

PROVIDERS = {
    "openai": ("https://api.openai.com/v1", "OPENAI_API_KEY"),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
}
if os.getenv("VLLM_BASE_URL"):
    PROVIDERS["vllm"] = (os.environ["VLLM_BASE_URL"].rstrip("/"), "VLLM_API_KEY")
_NO_KEY = "LLM API key missing: set OPENROUTER_API_KEY or OPENAI_API_KEY"


def vision_backend(ac: AssistantConfig) -> str:
    return "openrouter" if ac.openrouter_vision else ac.backend


class LlmClient:
    def __init__(self, config: Config):
        self.ac = config.assistant

    def key(self) -> Optional[str]:
        p = PROVIDERS.get(self.ac.backend)
        return os.environ.get(p[1]) if p else None

    def available(self) -> bool:
        return bool(self.key())

    def _cloud_image(self, messages, images=None) -> bool:
        return self.ac.openrouter_vision and (bool(images) or any(
            isinstance(part, dict) and part.get("type") == "image_url"
            for m in messages if isinstance(m.get("content"), list) for part in m["content"]
        ))

    def _key_error(self, messages, images) -> Optional[str]:
        if self._cloud_image(messages, images):
            return None if os.getenv("OPENROUTER_API_KEY") else "Missing OPENROUTER_API_KEY"
        return None if self.available() else _NO_KEY

    def model_for(self, images, model_override: Optional[str] = None) -> str:
        if model_override:
            return model_override
        if images:
            return self.ac.cloud_vision_model or self.ac.model
        return self.ac.model

    def _post(self, payload: dict) -> requests.Response:
        backend = vision_backend(self.ac) if self._cloud_image(payload["messages"]) else self.ac.backend
        base, key_name = PROVIDERS[backend]
        key = os.environ.get(key_name)
        if not key:
            raise RuntimeError(f"Missing {key_name}")
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        return http_post(f"{base}/chat/completions", headers=headers,
                         json=payload, timeout=self.ac.timeout, stream=payload["stream"])

    def payload(self, messages, images, tools, stream: bool, json_schema=None,
                *, model_override: Optional[str] = None, max_tokens: Optional[int] = None,
                temperature: Optional[float] = None) -> dict:
        payload: dict[str, Any] = {
            "model": self.model_for(images, model_override=model_override),
            "messages": _attach_images(wire_messages(messages), images),
            "temperature": self.ac.temperature if temperature is None else temperature,
            "max_tokens": max_tokens or 1600,
            "stream": stream,
        }
        cloud_image = self._cloud_image(payload["messages"])
        if cloud_image:
            payload["model"] = self.ac.cloud_vision_model
            payload["reasoning"] = {"enabled": False}
        elif self.ac.backend == "openai":
            del payload["max_tokens"]
            if temperature is None:
                del payload["temperature"]
            payload["max_completion_tokens"] = max_tokens or 8000
        elif self.ac.backend == "vllm" and not self.ac.thinking:
            payload["chat_template_kwargs"] = {"enable_thinking": False}
        if tools:
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "reply", "schema": json_schema}}
            if self.ac.backend == "openrouter" and not cloud_image:
                payload["reasoning"] = {"effort": "low"}
        return payload

    def chat_unmasked(self, messages: list[dict], *, images=None, tools=None, json_schema=None,
                      model=None, max_tokens=None, temperature=None) -> ChatResult:
        """Send pre-masked messages or a public webpage for PhishAgent."""
        if error := self._key_error(messages, images):
            return ChatResult(error=error)
        payload = self.payload(messages, images, tools, stream=False, json_schema=json_schema,
                               model_override=model, max_tokens=max_tokens, temperature=temperature)
        response = self._post(payload)
        response.raise_for_status()
        choice = response.json()["choices"][0]
        msg = choice["message"]
        if self._cloud_image(payload["messages"]) and (
            choice.get("finish_reason") in ("length", "error", "content_filter")
            or not (msg.get("content") or msg.get("tool_calls"))
        ):
            return ChatResult(error="Incomplete OpenRouter vision response")
        return ChatResult(content=msg.get("content") or "", tool_calls=_norm_tool_calls(msg.get("tool_calls")))

    def chat(self, messages: list[dict], *, images: Optional[list[str]] = None,
             tools: Optional[list[dict]] = None, json_schema: Optional[dict] = None,
             model: Optional[str] = None, max_tokens: Optional[int] = None,
             temperature: Optional[float] = None) -> ChatResult:
        m = Masker()
        messages = m.mask_messages(messages)
        try:
            res = self.chat_unmasked(messages, images=images, tools=tools, json_schema=json_schema,
                                     model=model, max_tokens=max_tokens, temperature=temperature)
        except Exception as exc:  # noqa: BLE001
            return ChatResult(error=self._error(exc, model, images, messages))
        return ChatResult(content=m.unmask(res.content), tool_calls=m.unmask_any(res.tool_calls), error=res.error)

    def stream(self, messages: list[dict], *, images: Optional[list[str]] = None,
               tools: Optional[list[dict]] = None, model: Optional[str] = None,
               max_tokens: Optional[int] = None, max_retries: int = 0) -> Iterator[tuple[str, Any]]:
        if error := self._key_error(messages, images):
            yield ("error", error)
            return
        m = Masker()
        messages = m.mask_messages(messages)
        for attempt in range(max_retries + 1):
            started = False
            try:
                payload = self.payload(messages, images, tools, stream=True, model_override=model, max_tokens=max_tokens)
                for event in _unmask_stream(self._stream_chunks(payload), m):
                    started = True
                    yield event
                return
            except Exception as exc:  # noqa: BLE001
                transient = isinstance(exc, (requests.ConnectionError, requests.Timeout))
                if isinstance(exc, requests.HTTPError) and exc.response is not None:
                    status = exc.response.status_code
                    transient = status in (408, 409, 429) or status >= 500
                if started or not transient or attempt == max_retries:
                    yield ("error", self._error(exc, model, images, messages))
                    return
                time.sleep(min(2 ** attempt, 8))

    def _error(self, exc: Exception, model: Optional[str], images, messages) -> str:
        if self._cloud_image(messages, images):
            return _format_client_error(exc, backend="openrouter", model=self.ac.cloud_vision_model,
                                        timeout=self.ac.timeout)
        return _format_client_error(exc, backend=self.ac.backend, model=model or self.model_for(images),
                                    timeout=self.ac.timeout)

    def _stream_chunks(self, payload: dict) -> Iterator[tuple[str, Any]]:
        content = []
        calls: dict[int, dict] = {}
        with self._post(payload) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if not line or not line.startswith(b"data: "):
                    continue
                body = line[6:].decode("utf-8", "replace")
                if body.strip() == "[DONE]":
                    break
                try:
                    delta = json.loads(body)["choices"][0].get("delta", {})
                except (json.JSONDecodeError, KeyError, IndexError):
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
        yield ("done", ChatResult(content="".join(content), tool_calls=[calls[i] for i in sorted(calls)]))


def _b64_image_mime(b64_str: str) -> str:
    try:
        return detect_image_mime(base64.b64decode(b64_str[:64] + "===", validate=False))
    except Exception:  # noqa: BLE001
        return "image/png"


def _attach_images(messages: list[dict], images: Optional[list[str]]) -> list[dict]:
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


def wire_messages(messages: list[dict]) -> list[dict]:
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
