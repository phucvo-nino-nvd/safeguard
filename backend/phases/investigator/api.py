from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from common import config as settings
from common.llm import PROVIDERS
from common.runtime import is_demo_settings_locked
from common.schema import CaseAssessment, EmailArtifact
from common.store.api import session_event_stream
from common.store.main import SessionStore, get_result, open_session_store
from phases.investigator.chat import Assistant
from phases.investigator.main import case_json, case_steps
from phases.investigator.tools.main import enabled_tools
from phases.investigator.tools.risk_detection.artifact import analyze_upload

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
        "effective_tools": [t["name"] for t in enabled_tools(cfg)]
                           + (["check_transaction"] if "check_transaction" in ac.allowed_tools else []),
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

    def events():
        for event in assistant.run(session_id, message):
            yield json.dumps(event)

    return session_event_stream(store, events())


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



@router.get("/result/{artifact_id}")
def result(artifact_id: str) -> JSONResponse:
    res = get_result(artifact_id)
    if res is None:
        raise HTTPException(status_code=404, detail="unknown artifact id")
    return JSONResponse(res.model_dump(mode="json"))


@router.get("/assess/{session_id}", response_model=CaseAssessment)
def assess(session_id: str) -> Response:
    with open_session_store() as store:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        return Response(case_json(store, session_id, settings.effective()), media_type="application/json")


@router.get("/assess/{session_id}/stream")
def assess_stream(session_id: str) -> StreamingResponse:
    store = open_session_store()
    if store.get_session(session_id) is None:
        store.close()
        raise HTTPException(status_code=404, detail="unknown session")
    steps = case_steps(store, session_id, settings.effective())

    def events():
        try:
            while True:
                yield json.dumps(next(steps), ensure_ascii=False, default=str)
        except StopIteration as stop:
            yield f'{{"type": "case", "assessment": {stop.value}}}'

    return session_event_stream(store, events())


@router.post("/cases/{session_id}/evidence/{artifact_id}/product")
def confirm_product(session_id: str, artifact_id: str) -> JSONResponse:
    from common.tools.reverse_image import reverse_image
    from common.tools.vision_inspect import inspect_product_image

    cfg = settings.effective()
    if not cfg.assistant.allow_web_search:
        raise HTTPException(status_code=409, detail="Cần bật Tìm kiếm web để tìm ảnh trùng và soi tình trạng máy.")
    with open_session_store() as store:
        att = next((a for a in store.get_attachments(session_id)
                    if a["artifact_id"] == artifact_id and a.get("bytes_ref")), None)
        saved = store.get_artifact_json(session_id, artifact_id) if att else None
        if not att or not saved:
            raise HTTPException(status_code=404, detail="không tìm thấy ảnh")
        raw = Path(att["bytes_ref"]).read_bytes()
        artifact = EmailArtifact.model_validate_json(saved)
        sha = artifact.image_sha256 or hashlib.sha256(raw).hexdigest()
        status, detail, pages = reverse_image(raw, sha)
        artifact.product_photo = True
        artifact.image_web = {"status": status, "detail": detail, "pages": pages}
        artifact.product_vision = inspect_product_image(raw, sha, cfg)
        store.set_evidence(session_id, artifact_id, att.get("text") or "", artifact.model_dump_json())
        result = analyze_upload(artifact, cfg)
        store.set_result_json(session_id, artifact_id, result.model_dump_json())
        return JSONResponse({"image_web": artifact.image_web, "product_vision": artifact.product_vision})
