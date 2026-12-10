from __future__ import annotations

import json
import os

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from common import config as settings
from common.llm.internet import PROVIDERS
from common.runtime import is_demo_settings_locked
from common.store.main import SessionStore, get_result, open_session_store
from phases.investigator.chat import Assistant
from phases.investigator.tools.main import enabled_tools

router = APIRouter(tags=["investigator"])


@router.get("/assistant/status")
def assistant_status() -> JSONResponse:
    cfg = settings.effective()
    ac = cfg.assistant
    try:
        available = Assistant(cfg, SessionStore(cfg)).available()
    except Exception:  # noqa: BLE001
        available = False
    return JSONResponse({
        "enabled": ac.enable_assistant, "available": available,
        "backend": ac.backend, "backends": list(PROVIDERS), "model": ac.model,
        "permissions": {"allow_web_search": ac.allow_web_search, "allow_cloud_ocr": ac.allow_cloud_ocr,
                        "memory_enabled": ac.memory_enabled},
        "datalab_key": bool(os.environ.get("DATALAB_API_KEY")),
        "settings_locked": is_demo_settings_locked(),
        "allowed_tools": ac.allowed_tools,
        "effective_tools": [t["name"] for t in enabled_tools(cfg)],
    })


@router.post("/assistant/chat")
async def assistant_chat(request: Request):
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    session_id = body.get("session_id")
    message = body.get("message", "")
    if not session_id or not message:
        raise HTTPException(status_code=400, detail="session_id and message required")
    store = open_session_store()
    if store.get_session(session_id) is None:
        store.close()
        raise HTTPException(status_code=404, detail="unknown session")
    assistant = Assistant(settings.effective(), store, resolver=get_result)
    if not assistant.available():
        store.close()
        raise HTTPException(status_code=501, detail="assistant disabled or unavailable")
    edit_turn = body.get("edit_turn")
    if type(edit_turn) is int and edit_turn >= 0:
        store.truncate_turn(session_id, edit_turn)

    def gen():
        try:
            for event in assistant.run(session_id, message):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:  # noqa: BLE001 — a mid-stream failure must not hang the client
            yield f"data: {json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            yield "data: [DONE]\n\n"
            store.close()

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.get("/settings")
def get_settings() -> JSONResponse:
    cfg = settings.effective()
    return JSONResponse({"assistant": settings.effective_assistant(cfg), "language": cfg.language})


@router.patch("/settings")
async def patch_settings(request: Request) -> JSONResponse:
    if is_demo_settings_locked():
        raise HTTPException(status_code=403, detail="Cài đặt toàn cục đang khóa trên bản demo công khai.")
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="request body must be valid JSON") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    patch = dict(body["assistant"]) if isinstance(body.get("assistant"), dict) else dict(body)
    if "language" in body:
        patch["language"] = body["language"]
    try:
        effective = settings.save_overrides(settings.CONFIG, patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — validation/type error
        raise HTTPException(status_code=422, detail=f"invalid settings: {exc}") from exc
    settings.reload()
    return JSONResponse({"assistant": effective, "language": settings.effective().language})

