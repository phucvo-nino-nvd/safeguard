from __future__ import annotations

import json
import os

import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from common import config as settings
from common.llm.internet import PROVIDERS
from common.runtime import http_get, is_demo_settings_locked
from common.store.main import SessionStore, get_result, open_session_store
from roles.investigator.chat import Assistant
from roles.investigator.tools import enabled_tools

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
        "backend": ac.backend, "backends": ["ollama", *PROVIDERS], "model": ac.model, "vision_model": ac.vision_model,
        "permissions": {"allow_network": ac.allow_network, "allow_web_search": ac.allow_web_search,
                        "allow_web_fetch": ac.allow_web_fetch,
                        "allow_cloud_ocr": ac.allow_cloud_ocr, "memory_enabled": ac.memory_enabled},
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
    cfg = settings.saved()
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


_OLLAMA_CHAT_PREFS = ("qwen3.5", "llama3.1", "qwen3", "qwen2.5", "llama3", "gemma", "mistral")
_OLLAMA_VISION_PREFS = ("vision", "-vl", "llava", "minicpm-v", "qwen3.5", "qwen2.5vl", "qwen2.5-vl", "gemma3", "moondream")


def _pick_ollama_recommendations(models: list[str]) -> tuple[str | None, str | None]:
    if not models:
        return None, None
    non_embed = [m for m in models if "embed" not in m.lower()]
    rec_model: str | None = None
    for sub in _OLLAMA_CHAT_PREFS:
        match = next((m for m in non_embed if sub in m.lower()), None)
        if match:
            rec_model = match
            break
    if rec_model is None:
        rec_model = non_embed[0] if non_embed else models[0]

    rec_vision: str | None = None
    for sub in _OLLAMA_VISION_PREFS:
        match = next((m for m in non_embed if sub in m.lower()), None)
        if match:
            rec_vision = match
            break
    if rec_vision is None:
        rec_vision = rec_model
    return rec_model, rec_vision


@router.get("/settings/ollama-models")
def get_ollama_models() -> JSONResponse:
    cfg = settings.effective()
    base_url = (
        cfg.assistant.base_url
        if cfg.assistant.backend == "ollama" and cfg.assistant.base_url
        else "http://localhost:11434"
    ).rstrip("/")
    try:
        resp = http_get(f"{base_url}/api/tags", timeout=2.0)
        if resp.status_code != 200:
            return JSONResponse({
                "reachable": False,
                "base_url": base_url,
                "models": [],
                "recommended_model": None,
                "recommended_vision_model": None,
            })
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("unexpected /api/tags payload")
        models = [
            m["name"]
            for m in data.get("models", [])
            if isinstance(m, dict) and m.get("name")
        ]
    except (requests.RequestException, ValueError):
        return JSONResponse({
            "reachable": False,
            "base_url": base_url,
            "models": [],
            "recommended_model": None,
            "recommended_vision_model": None,
        })
    rec_model, rec_vision = _pick_ollama_recommendations(models)
    return JSONResponse({
        "reachable": True,
        "base_url": base_url,
        "models": models,
        "recommended_model": rec_model,
        "recommended_vision_model": rec_vision,
    })

