from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Callable, Literal, Optional, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages
from pydantic import BaseModel, Field

from common.config import Config
from common.schema import CaseAssessment
from common.store.main import SessionStore


Resolver = Optional[Callable[[str], Any]]


@dataclass
class Tool:
    name: str
    permission: Optional[str]
    description: str
    parameters: dict
    fn: Callable[[dict, Config, Resolver], dict]


class AgentReason(BaseModel):
    text: str = Field(description="Vì sao điều này đáng chú ý, viết bằng tiếng Việt")
    quote: str = Field(description="Đoạn ngắn chép nguyên văn từ khối bằng chứng")
    evidence_id: str = Field(description="id của khối bằng chứng chứa trích dẫn")


class AgentVerdict(BaseModel):
    verdict: Literal["HIGH_RISK", "SUSPICIOUS", "VERIFICATION_REQUIRED", "LOW_RISK"]
    score: int = Field(description="Điểm rủi ro 0-100 nằm trong khoảng của verdict")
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
    assessment: Optional[CaseAssessment] = None
