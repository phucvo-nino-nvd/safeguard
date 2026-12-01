from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from common.runtime import bump_intel_version, is_demo_settings_locked
from common.threat_feeds import ThreatIntelStore
from core import settings_store

router = APIRouter(tags=["feeds"])


class ReportIndicatorRequest(BaseModel):
    kind: Literal["phone", "bank_account", "domain", "url", "ip"]
    value: str = Field(..., min_length=3, max_length=2048)
    bank: Optional[str] = Field(None, max_length=64)
    source: str = Field("community-report", min_length=1, max_length=64)
    verdict: Literal["malicious", "allow"] = "malicious"


@router.get("/feeds/status")
def feeds_status() -> JSONResponse:
    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        return JSONResponse(store.stats())
    finally:
        store.close()


@router.post("/feeds/update")
def feeds_update() -> JSONResponse:
    if is_demo_settings_locked():
        raise HTTPException(status_code=403, detail="Đồng bộ Threat Feeds đang khóa trên bản demo công khai.")
    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        results = store.sync()
        bump_intel_version()
        return JSONResponse({"results": results})
    finally:
        store.close()


@router.post("/feeds/report")
def feeds_report(req: ReportIndicatorRequest) -> JSONResponse:
    """Persist a user/community-reported malicious or allowlisted indicator into the local store."""
    if is_demo_settings_locked():
        raise HTTPException(status_code=403, detail="Báo cáo chỉ báo lên Threat Feeds đang khóa trên bản demo công khai.")
    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        try:
            saved = store.add_indicator(
                req.kind, req.value, verdict=req.verdict, source=req.source, bank=req.bank,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        bump_intel_version()
        return JSONResponse({"status": "saved", **saved})
    finally:
        store.close()
