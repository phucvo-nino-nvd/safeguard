from __future__ import annotations

import json
from typing import Any, Iterator, Optional

from common.config import Config
from common.runtime import http_post
from common.schema import ChatResult


class LocalClient:
    def __init__(self, config: Config):
        self.ac = config.assistant

    def available(self) -> bool:
        return bool(self.ac.base_url)

    def model_for(self, images, model_override: Optional[str] = None) -> str:
        if images:
            return self.ac.vision_model or self.ac.model
        return model_override or self.ac.model

    def payload(self, messages, images, tools, stream: bool, json_schema=None,
                *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> dict:
        model = self.model_for(images, model_override=model_override)
        payload: dict[str, Any] = {
            "model": model,
            "messages": _attach_images(list(messages), images),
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
            payload["tools"] = [{"type": "function", "function": t} for t in tools]
        if json_schema:
            payload["format"] = json_schema
        return payload

    def chat(self, messages, images, tools, json_schema=None,
             *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> ChatResult:
        r = http_post(f"{self.ac.base_url}/api/chat",
                      json=self.payload(messages, images, tools, stream=False, json_schema=json_schema,
                                        model_override=model_override, max_tokens=max_tokens),
                      timeout=self.ac.timeout)
        r.raise_for_status()
        msg = r.json().get("message", {}) or {}
        return ChatResult(content=msg.get("content", "") or "", tool_calls=msg.get("tool_calls") or [])

    def stream(self, messages, images, tools=None,
               *, model_override: Optional[str] = None, max_tokens: Optional[int] = None) -> Iterator[tuple[str, Any]]:
        content = []
        with http_post(f"{self.ac.base_url}/api/chat",
                       json=self.payload(messages, images, tools, stream=True,
                                         model_override=model_override, max_tokens=max_tokens),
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
                if chunk.get("done"):
                    break
        yield ("done", ChatResult(content="".join(content)))


def _attach_images(messages: list[dict], images: Optional[list[str]]) -> list[dict]:
    if not images:
        return messages
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            m["images"] = list(images)
            break
    return out
