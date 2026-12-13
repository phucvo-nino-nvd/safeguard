from __future__ import annotations

import operator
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


def params(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required}


class AgentReason(BaseModel):
    text: str = Field(description="Vì sao điều này đáng chú ý, viết bằng tiếng Việt")
    quote: str = Field(description="Đoạn ngắn chép nguyên văn từ khối bằng chứng")
    evidence_id: str = Field(description="id của khối bằng chứng chứa trích dẫn")


class AgentVerdict(BaseModel):
    verdict: Literal["HIGH_RISK", "SUSPICIOUS", "VERIFICATION_REQUIRED", "LOW_RISK"]
    reasons: list[AgentReason]


class AgentJudgment(BaseModel):
    verdict: Literal["HIGH_RISK", "SUSPICIOUS", "VERIFICATION_REQUIRED", "LOW_RISK", "NOT_ENOUGH_INFO"]
    reasons: list[AgentReason]
    missing: str = Field(description="Khi verdict là NOT_ENOUGH_INFO: còn thiếu chính xác thông tin gì; ngược lại để chuỗi rỗng")


class CaseState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    session_id: str
    evidence: dict[str, str]
    customer_phones: list[str]
    rule_findings: list[dict]
    turn_start: int
    case: str
    record: Annotated[list[str], operator.add]
    tool_evidence: Annotated[dict[str, str], operator.or_]
    lookup_hits: list[tuple[str, dict]]
    checked: list[str]
    retry_targets: list[str]
    iteration: int
    acted: bool
    verdict: Optional[dict]
    result: dict


@dataclass
class CaseContext:
    store: SessionStore
    assessment: Optional[CaseAssessment] = None
