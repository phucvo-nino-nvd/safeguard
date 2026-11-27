"""Investigator schema: one LLM turn. Ported from scop3.llm.client."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from core.config import Config


@dataclass
class ChatResult:
    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)  # [{name, arguments(dict), id}]
    error: Optional[str] = None


# resolver(artifact_id) -> (EmailArtifact, AnalysisResult) | None, injected by the assistant.
Resolver = Optional[Callable[[str], Any]]


@dataclass
class Tool:
    name: str
    permission: Optional[str]  # None = always allowed (local/offline); else an AssistantConfig flag
    description: str
    parameters: dict
    fn: Callable[[dict, Config, Resolver], dict]
