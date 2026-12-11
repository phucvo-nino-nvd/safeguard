from __future__ import annotations

from typing import Any, Iterator, Optional

from common.config import Config
from common.schema import ChatResult


class MockLlmClient:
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
               model: Optional[str] = None, max_tokens: Optional[int] = None,
               max_retries: int = 0) -> Iterator[tuple[str, Any]]:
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
