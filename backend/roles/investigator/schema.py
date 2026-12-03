"""Investigator schema: one LLM turn. Ported from scop3.llm.client."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Callable, Literal, Optional, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages
from pydantic import BaseModel, Field

from common.config import Config
from store.main import SessionStore


# resolver(artifact_id) -> (EmailArtifact, AnalysisResult) | None, injected by the assistant.
Resolver = Optional[Callable[[str], Any]]


@dataclass
class Tool:
    name: str
    permission: Optional[str]  # None = always allowed (local/offline); else an AssistantConfig flag
    description: str
    parameters: dict
    fn: Callable[[dict, Config, Resolver], dict]


class AgentReason(BaseModel):
    text: str = Field(description="Why this matters, in Vietnamese")
    quote: str = Field(description="Short span copied verbatim from the evidence block")
    evidence_id: str = Field(description="id of the evidence block the quote comes from")


class AgentVerdict(BaseModel):
    verdict: Literal["HIGH_RISK", "SUSPICIOUS", "VERIFICATION_REQUIRED", "LOW_RISK"]
    score: int = Field(description="0-100 risk score inside the verdict's band")
    reasons: list[AgentReason]


class CaseState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    session_id: str
    evidence: dict[str, str]
    rule_findings: list[dict]
    turn_start: int
    verdict: Optional[dict]
    result: dict


@dataclass
class CaseContext:
    store: SessionStore
