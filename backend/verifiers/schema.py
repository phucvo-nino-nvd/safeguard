"""Verifiers schema: a permissioned tool. Ported from scop3.llm.tools."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from backend.core.config import Config

# resolver(artifact_id) -> (EmailArtifact, AnalysisResult) | None, injected by the assistant.
Resolver = Optional[Callable[[str], Any]]


@dataclass
class Tool:
    name: str
    permission: Optional[str]  # None = always allowed (local/offline); else an AssistantConfig flag
    description: str
    parameters: dict
    fn: Callable[[dict, Config, Resolver], dict]
