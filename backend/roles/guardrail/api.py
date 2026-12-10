from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from common import config as settings
from common.schema import CaseAssessment, EmailArtifact, TransactionFacts
from common.store.main import get_result, open_session_store
from roles.guardrail.explore import based_on, explore_case
from roles.guardrail.main import _case_vietqrs, analyze_artifact, cached_case, case_json, case_steps
from roles.guardrail.report import CSP, render_report

router = APIRouter(tags=["guardrail"])


@router.get("/result/{artifact_id}")
def result(artifact_id: str) -> JSONResponse:
    res = get_result(artifact_id)
    if res is None:
        raise HTTPException(status_code=404, detail="unknown artifact id")
    return JSONResponse(res.model_dump(mode="json"))


@router.get("/assess/{session_id}", response_model=CaseAssessment)
def assess(session_id: str) -> Response:
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        return Response(case_json(store, session_id, settings.effective()), media_type="application/json")
    finally:
        store.close()


@router.get("/assess/{session_id}/stream")
def assess_stream(session_id: str) -> StreamingResponse:
    store = open_session_store()
    if store.get_session(session_id) is None:
        store.close()
        raise HTTPException(status_code=404, detail="unknown session")
    steps = case_steps(store, session_id, settings.effective())

    def gen():
        try:
            while True:
                yield f"data: {json.dumps({'type': 'status', 'stage': 'assessing', 'name': next(steps)})}\n\n"
        except StopIteration as stop:
            yield f'data: {{"type": "case", "assessment": {stop.value}}}\n\n'
        except Exception as exc:  # noqa: BLE001 — a mid-stream failure must not hang the client
            yield f"data: {json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            yield "data: [DONE]\n\n"
            store.close()

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.post("/cases/{session_id}/explore")
def explore(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        nodes = explore_case(store, session_id, settings.effective())
        return JSONResponse({"nodes": nodes})
    finally:
        store.close()


@router.post("/cases/{session_id}/evidence/{artifact_id}/product")
def confirm_product(session_id: str, artifact_id: str) -> JSONResponse:
    from detectors.live_intel import reverse_image
    from detectors.vision_inspect import inspect_product_image

    cfg = settings.effective()
    if not cfg.assistant.allow_web_search:
        raise HTTPException(status_code=409, detail="Cần bật Tìm kiếm web để tìm ảnh trùng và soi tình trạng máy.")
    store = open_session_store()
    try:
        att = next((a for a in store.get_attachments(session_id)
                    if a["artifact_id"] == artifact_id and a.get("bytes_ref")), None)
        saved = store.get_artifact_json(session_id, artifact_id) if att else None
        if not att or not saved:
            raise HTTPException(status_code=404, detail="không tìm thấy ảnh")
        raw = Path(att["bytes_ref"]).read_bytes()
        artifact = EmailArtifact.model_validate_json(saved)
        sha = artifact.image_sha256 or att.get("sha256") or ""
        status, detail, pages = reverse_image(raw, sha)
        artifact.product_photo = True
        artifact.image_web = {"status": status, "detail": detail, "pages": pages}
        artifact.product_vision = inspect_product_image(raw, sha, cfg)
        store.set_evidence(session_id, artifact_id, att.get("text") or "", artifact.model_dump_json())
        result = analyze_artifact(artifact, cfg)
        store.set_result_json(session_id, artifact_id, result.model_dump_json())
        return JSONResponse({"image_web": artifact.image_web, "product_vision": artifact.product_vision})
    finally:
        store.close()


@router.get("/cases/{session_id}/explore")
def get_explore(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        explored = store.get_exploration(session_id)
        fresh = bool(explored) and explored["based_on"] == based_on(store, session_id)
        return JSONResponse({"nodes": explored["nodes"] if fresh else [], "fresh": fresh})
    finally:
        store.close()


@router.get("/assess/{session_id}/report", response_class=HTMLResponse)
def assess_report(session_id: str) -> HTMLResponse:
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        atts = store.get_attachments(session_id)
        versions = store.get_facts(session_id)
        facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
        vietqrs = _case_vietqrs(store, session_id, atts)
        assessment = cached_case(store, session_id, settings.effective())
        html = render_report(assessment, atts, facts=facts, vietqrs=vietqrs)
    finally:
        store.close()
    return HTMLResponse(html, headers={"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff"})
