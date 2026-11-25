"""Investigator schema: one LLM turn. Ported from scop3.llm.client."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class ChatResult:
    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)  # [{name, arguments(dict), id}]
    raw: dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
