from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from common.threat_feeds import ThreatIntelStore
from core import settings_store

router = APIRouter(tags=["feeds"])


@router.get("/feeds/status")
def feeds_status() -> JSONResponse:
    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        return JSONResponse(store.stats())
    finally:
        store.close()


@router.post("/feeds/update")
def feeds_update() -> JSONResponse:
    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        return JSONResponse({"results": store.sync()})
    finally:
        store.close()
