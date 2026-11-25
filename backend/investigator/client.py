"""Local-LLM chat client: multi-turn, vision, tool-calling, streaming.

Supersedes the transport in :mod:`detectors.judge` for the assistant's needs (``judge.py`` is
left untouched and keeps its single-shot ``/api/generate`` path). Talks to Ollama ``/api/chat``
(which carries ``messages``, base64 ``images`` for vision, and ``tools`` for function-calling)
and OpenAI-compatible ``/chat/completions``. Every failure is caught and surfaced as
``ChatResult(error=...)`` — the assistant never crashes on a model/network problem.

A :class:`MockLlmClient` (``backend='mock'``) makes the whole agent loop, tools, sessions and API
testable with no Ollama/GPU: it replays a scripted list of :class:`ChatResult` and records the
``images``/``tools`` it was handed so tests can assert permission gating and vision behaviour.
"""

from __future__ import annotations

import json
from typing import Any, Iterator, Optional

from core.config import Config
from core.logging import get_logger
from investigator.schema import ChatResult

log = get_logger("llm.client")

_OPENAI_URL = "https://api.openai.com/v1/chat/completions"




def make_client(config: Config):
    """Return the client for the configured backend (``mock`` -> MockLlmClient)."""
    return MockLlmClient(config) if config.assistant.backend == "mock" else LlmClient(config)


# --------------------------------------------------------------------------- #
class LlmClient:
    def __init__(self, config: Config):
        self.config = config
        self.ac = config.assistant

    def available(self) -> bool:
        if self.ac.backend == "openai":
            return bool(self.config.openai_key())
        try:
            import requests  # noqa: F401
        except ImportError:
            return False
        return bool(self.ac.base_url)

    # -- non-streaming -------------------------------------------------------
    def chat(self, messages: list[dict], *, images: Optional[list[str]] = None,
             tools: Optional[list[dict]] = None, json_schema: Optional[dict] = None) -> ChatResult:
        """``json_schema`` constrains the reply to JSON matching it (structured output)."""
        try:
            if self.ac.backend == "openai":
                return self._openai_chat(messages, images, tools, json_schema)
            return self._ollama_chat(messages, images, tools, json_schema)
        except Exception as exc:  # noqa: BLE001 — never raise into the assistant
            log.debug("chat failed: %s", exc)
            return ChatResult(error=type(exc).__name__)

    # -- streaming -----------------------------------------------------------
    def stream(self, messages: list[dict], *, images: Optional[list[str]] = None,
               tools: Optional[list[dict]] = None) -> Iterator[tuple[str, Any]]:
        try:
            if self.ac.backend == "openai":
                yield from self._openai_stream(messages, images, tools)
            else:
                yield from self._ollama_stream(messages, images, tools)
        except Exception as exc:  # noqa: BLE001
            log.debug("stream failed: %s", exc)
            yield ("error", type(exc).__name__)

    # -- Ollama --------------------------------------------------------------
    def _ollama_payload(self, messages, images, tools, stream: bool, json_schema=None) -> dict:
        msgs = _attach_images(list(messages), images)
        payload: dict[str, Any] = {
            "model": self._model_for(images),
            "messages": msgs,
            "stream": stream,
            "options": {"temperature": self.ac.temperature, "num_ctx": self.ac.num_ctx},
        }
        if tools:
            # Ollama needs the OpenAI-style envelope; a bare {name,description,parameters} makes it
            # bind an EMPTY tool name, which then gets dropped and the tool never runs.
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["format"] = json_schema  # Ollama structured outputs
        return payload

    def _ollama_chat(self, messages, images, tools, json_schema=None) -> ChatResult:
        import requests
        r = requests.post(f"{self.ac.base_url}/api/chat",
                          json=self._ollama_payload(messages, images, tools, stream=False,
                                                    json_schema=json_schema),
                          timeout=self.ac.timeout)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {}) or {}
        return ChatResult(content=msg.get("content", "") or "",
                          tool_calls=_norm_tool_calls(msg.get("tool_calls"), "ollama"), raw=data)

    def _ollama_stream(self, messages, images, tools) -> Iterator[tuple[str, Any]]:
        import requests
        content, calls = [], []
        with requests.post(f"{self.ac.base_url}/api/chat",
                           json=self._ollama_payload(messages, images, tools, stream=True),
                           timeout=self.ac.timeout, stream=True) as r:
            r.raise_for_status()
            for line in r.iter_lines():
                if not line:
                    continue
                chunk = json.loads(line.decode("utf-8", "replace"))
                msg = chunk.get("message", {}) or {}
                if msg.get("content"):
                    content.append(msg["content"])
                    yield ("token", msg["content"])
                if msg.get("tool_calls"):
                    calls.extend(_norm_tool_calls(msg["tool_calls"], "ollama"))
                if chunk.get("done"):
                    break
        yield ("done", ChatResult(content="".join(content), tool_calls=calls))

    # -- OpenAI --------------------------------------------------------------
    def _openai_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.config.openai_key()}", "Content-Type": "application/json"}

    def _openai_payload(self, messages, images, tools, stream: bool, json_schema=None) -> dict:
        msgs = _openai_attach_images(list(messages), images)
        payload: dict[str, Any] = {"model": self._model_for(images), "messages": msgs,
                                   "temperature": self.ac.temperature, "stream": stream}
        if tools:
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["response_format"] = {"type": "json_schema",
                                          "json_schema": {"name": "reply", "schema": json_schema}}
        return payload

    def _openai_chat(self, messages, images, tools, json_schema=None) -> ChatResult:
        import requests
        r = requests.post(_OPENAI_URL, headers=self._openai_headers(),
                          json=self._openai_payload(messages, images, tools, stream=False,
                                                    json_schema=json_schema),
                          timeout=self.ac.timeout)
        r.raise_for_status()
        data = r.json()
        msg = data["choices"][0]["message"]
        return ChatResult(content=msg.get("content") or "",
                          tool_calls=_norm_tool_calls(msg.get("tool_calls"), "openai"), raw=data)

    def _openai_stream(self, messages, images, tools) -> Iterator[tuple[str, Any]]:
        import requests
        content = []
        with requests.post(_OPENAI_URL, headers=self._openai_headers(),
                           json=self._openai_payload(messages, images, tools, stream=True),
                           timeout=self.ac.timeout, stream=True) as r:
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
        yield ("done", ChatResult(content="".join(content)))

    def _model_for(self, images) -> str:
        return self.ac.vision_model if images else self.ac.model


# --------------------------------------------------------------------------- #
class MockLlmClient:
    """Scriptable, offline client for tests. Replays ``script`` (a list of ChatResult)."""

    def __init__(self, config: Config, script: Optional[list[ChatResult]] = None):
        self.config = config
        self.script: list[ChatResult] = list(script or [])
        self.calls = 0
        self.last_images: Optional[list[str]] = None
        self.last_tools: Optional[list[dict]] = None
        self.last_messages: Optional[list[dict]] = None

    def available(self) -> bool:
        return True

    def _next(self, images, tools, messages) -> ChatResult:
        self.last_images, self.last_tools, self.last_messages = images, tools, messages
        if self.calls < len(self.script):
            res = self.script[self.calls]
        else:
            res = ChatResult(content="(mock: no more scripted responses)")
        self.calls += 1
        return res

    def chat(self, messages, *, images=None, tools=None, json_schema=None) -> ChatResult:
        self.last_json_schema = json_schema
        return self._next(images, tools, messages)

    def stream(self, messages, *, images=None, tools=None) -> Iterator[tuple[str, Any]]:
        res = self._next(images, tools, messages)
        if res.error:
            yield ("error", res.error)
            return
        for ch in res.content:
            yield ("token", ch)
        yield ("done", res)


# --------------------------------------------------------------------------- #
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


def _openai_attach_images(messages: list[dict], images: Optional[list[str]]) -> list[dict]:
    """OpenAI: turn the last user message into multimodal content parts."""
    if not images:
        return messages
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            parts = [{"type": "text", "text": m.get("content", "")}]
            parts += [{"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b}"}}
                      for b in images]
            m["content"] = parts
            break
    return out


def _norm_tool_calls(raw: Any, provider: str) -> list[dict[str, Any]]:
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
