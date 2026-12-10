from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from common.store import main as store_main
from common.store.main import SessionStore, open_session_store

_IMAGE_MAGIC = ((b"\x89PNG", "image/png"), (b"\xff\xd8", "image/jpeg"), (b"GIF8", "image/gif"), (b"BM", "image/bmp"))


router = APIRouter(tags=["store"])


def session_event_stream(store: SessionStore, json_events: Iterable[str]) -> StreamingResponse:
    def frames():
        try:
            for event in json_events:
                yield f"data: {event}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            store.close()
        yield "data: [DONE]\n\n"

    return StreamingResponse(frames(), media_type="text/event-stream")


@router.get("/assistant/sessions")
def assistant_sessions() -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse({"sessions": store.list_sessions()})
    finally:
        store.close()


@router.post("/assistant/sessions")
def assistant_create_session(title: str = Form(None), id: str = Form(None, pattern=r"^[0-9a-f]{16}$")) -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse(store.create_session(title, sid=id))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "session id taken")
    finally:
        store.close()


@router.delete("/assistant/session/{session_id}")
def assistant_delete_session(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        return JSONResponse({"deleted": session_id if store.delete_session(session_id) else None})
    finally:
        store.close()


@router.get("/assistant/session/{session_id}")
def assistant_get_session(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        s = store.get_session(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"session": s, "messages": store.get_messages(session_id),
                             "attachments": store.get_attachments(session_id)})
    finally:
        store.close()


@router.delete("/assistant/session/{session_id}/evidence/{attachment_id}")
def delete_evidence(session_id: str, attachment_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        if not store.delete_attachment(session_id, attachment_id):
            raise HTTPException(status_code=404, detail="unknown evidence")
        return JSONResponse({"deleted": attachment_id})
    finally:
        store.close()


@router.get("/assistant/session/{session_id}/evidence/{attachment_id}/image")
def evidence_image(session_id: str, attachment_id: str) -> FileResponse:
    store = open_session_store()
    try:
        att = next((a for a in store.get_attachments(session_id) if a["id"] == attachment_id), None)
    finally:
        store.close()
    ref = Path(att["bytes_ref"]).resolve() if att and att["bytes_ref"] else None
    if not ref or not ref.is_relative_to(store_main.MEDIA_DIR.resolve()) or not ref.is_file():
        raise HTTPException(status_code=404, detail="no image for this evidence")
    head = ref.read_bytes()[:12]
    media = next((t for m, t in _IMAGE_MAGIC if head.startswith(m)), None)
    if media is None and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        media = "image/webp"
    if media is None:
        raise HTTPException(status_code=415, detail="stored evidence is not an image")
    return FileResponse(ref, media_type=media, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600"})


@router.patch("/assistant/session/{session_id}")
async def assistant_rename_session(session_id: str, request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    title = (body or {}).get("title") if isinstance(body, dict) else None
    if not title or not str(title).strip():
        raise HTTPException(status_code=400, detail="title required")
    store = open_session_store()
    try:
        if not store.rename_session(session_id, str(title)):
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse({"id": session_id, "title": store.get_session(session_id)["title"]})
    finally:
        store.close()

