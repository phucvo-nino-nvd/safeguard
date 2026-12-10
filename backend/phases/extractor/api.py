from __future__ import annotations

import hashlib
import inspect
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from common import config as settings
from common.llm.internet import PROVIDERS
from common.llm.main import make_client
from common.schema import AnalysisResult, EmailArtifact, ExtractRequest, FactsVersion, SourceType, TransactionFacts
from common.store import main as store_main
from common.store.main import open_session_store
from detectors.live_intel import reverse_image
from detectors.vision_inspect import inspect_product_image
from phases.extractor.preprocess.audio import AUDIO_EXTENSIONS, ingest_audio
from phases.extractor.preprocess.intake import evidence_text, ingest_image, ingest_text, ingest_url
from phases.extractor.main import extract_session, session_evidence
from phases.extractor.preprocess.parser import parse_bytes

router = APIRouter(tags=["extractor"])
MAX_UPLOAD = 30 * 1024 * 1024
_IMAGE_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")


async def _read_upload_bounded(file: UploadFile, max_bytes: int, empty_msg: str = "empty upload") -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=f"file exceeds {max_bytes} bytes")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        raise HTTPException(status_code=400, detail=empty_msg)
    return raw


def _respond(artifact: EmailArtifact, result: AnalysisResult) -> JSONResponse:
    payload = {"id": artifact.artifact_id, "result": result.model_dump(mode="json")}
    if artifact.image_sha256:
        payload["ocr"] = {
            "engine": artifact.ocr_engine, "confidence": artifact.ocr_confidence,
            "theme": artifact.ocr_theme, "sender_hint": artifact.sender_hint,
        }
    return JSONResponse(payload)


@router.post("/analyze")
async def analyze(file: UploadFile = File(...)) -> JSONResponse:
    from roles.guardrail.main import analyze_bytes
    raw = await _read_upload_bounded(file, MAX_UPLOAD)
    cfg = settings.effective()
    try:
        artifact, result = await run_in_threadpool(analyze_bytes, raw, cfg, source_path=file.filename)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not analyze: {exc}") from exc
    return await run_in_threadpool(_respond, artifact, result)


@router.post("/scan/url")
async def scan_url(url: str = Form(...)) -> JSONResponse:
    from roles.guardrail.main import analyze_artifact
    url = (url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="empty url")
    cfg = settings.effective()

    def _run() -> JSONResponse:
        artifact = ingest_url(url)
        result = analyze_artifact(artifact, cfg)
        return _respond(artifact, result)

    try:
        return await run_in_threadpool(_run)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not analyze url: {exc}") from exc


@router.post("/scan/image")
async def scan_image(file: UploadFile = File(...)) -> JSONResponse:
    from roles.guardrail.main import analyze_artifact
    raw = await _read_upload_bounded(file, MAX_UPLOAD)
    cfg = settings.effective()
    try:
        artifact = await run_in_threadpool(ingest_image, raw, SourceType.CHAT, cfg)
    except RuntimeError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not OCR image: {exc}") from exc
    return await run_in_threadpool(lambda: _respond(artifact, analyze_artifact(artifact, cfg)))


@router.post("/cases/{session_id}/evidence")
async def add_evidence(session_id: str, file: Optional[UploadFile] = File(None),
                       text: Optional[str] = Form(None), url: Optional[str] = Form(None),
                       product: bool = Form(False)) -> JSONResponse:
    from roles.guardrail.main import analyze_artifact
    given = [x for x in (file, (text or "").strip(), (url or "").strip()) if x]
    if len(given) != 1:
        raise HTTPException(status_code=400, detail="send exactly one of: file, text, url")
    cfg = settings.effective()

    raw: Optional[bytes] = None
    name = ""
    ctype = ""
    if file is not None:
        raw = await _read_upload_bounded(file, min(MAX_UPLOAD, cfg.assistant.max_upload_bytes))
        name = file.filename or "upload"
        ctype = (file.content_type or "").lower()

    def _process() -> JSONResponse:
        store = open_session_store()
        try:
            if store.get_session(session_id) is None:
                raise HTTPException(status_code=404, detail="unknown session")
            bytes_ref = None
            if url and url.strip():
                from detectors.web_live import page_text
                page = page_text(url.strip(), cfg)
                artifact = ingest_text(f"{url.strip()}\n{page}", SourceType.URL) if page else ingest_url(url.strip())
                kind, ev_name = "url", url.strip()[:200]
            elif text and text.strip():
                artifact, kind, ev_name = ingest_text(text.strip(), SourceType.CHAT), "text", "pasted text"
            else:
                assert raw is not None
                ev_name = name
                lname = name.lower()
                if ctype.startswith("image/") or lname.endswith(_IMAGE_EXT):
                    try:
                        sig = inspect.signature(ingest_image)
                        if "skip_cloud_ocr" in sig.parameters or any(
                            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                        ):
                            artifact = ingest_image(raw, SourceType.CHAT, cfg, skip_cloud_ocr=product)
                        else:
                            artifact = ingest_image(raw, SourceType.CHAT, cfg)
                    except RuntimeError as exc:
                        raise HTTPException(status_code=501, detail=str(exc)) from exc
                    kind = "image"
                    if product:
                        artifact.product_photo = True
                        sha = artifact.image_sha256 or ""
                        if cfg.assistant.allow_network:
                            with ThreadPoolExecutor(max_workers=2) as pool:
                                f_web = pool.submit(reverse_image, raw, sha)
                                f_vis = pool.submit(inspect_product_image, raw, sha, cfg)
                                try:
                                    status, detail, pages = f_web.result()
                                    artifact.image_web = {"status": status, "detail": detail, "pages": pages}
                                except Exception as exc:  # noqa: BLE001
                                    artifact.image_web = {"status": "tool_error", "detail": type(exc).__name__, "pages": []}
                                try:
                                    artifact.product_vision = f_vis.result()
                                except Exception as exc:  # noqa: BLE001
                                    artifact.product_vision = {"status": "tool_error", "detail": type(exc).__name__}
                        else:
                            artifact.image_web = {"status": "not_checked", "detail": "tắt mạng", "pages": []}
                            artifact.product_vision = {"status": "not_checked", "detail": "tắt mạng"}
                    store_main.MEDIA_DIR.mkdir(parents=True, exist_ok=True)
                    ref = store_main.MEDIA_DIR / f"{artifact.artifact_id}.img"
                    ref.write_bytes(raw)
                    bytes_ref = str(ref)
                elif ctype.startswith("audio/") or lname.endswith(AUDIO_EXTENSIONS):
                    try:
                        artifact = ingest_audio(raw, name, cfg, content_type=ctype)
                    except ValueError as exc:
                        raise HTTPException(status_code=413 if "15MB" in str(exc) else 400, detail=str(exc)) from exc
                    except RuntimeError as exc:
                        raise HTTPException(status_code=501, detail=str(exc)) from exc
                    kind = "audio"
                elif lname.endswith((".eml", ".msg")):
                    artifact, kind = parse_bytes(raw, source_path=name), "eml"
                else:
                    artifact, kind = ingest_text(raw.decode("utf-8", "replace"), SourceType.CHAT), "text"
            result = analyze_artifact(artifact, cfg)
            store.add_attachment(
                session_id, artifact.artifact_id, ev_name, kind,
                sha256=artifact.image_sha256 or (hashlib.sha256(raw).hexdigest() if (kind == "audio" and raw is not None) else None),
                bytes_ref=bytes_ref,
                text=evidence_text(artifact),
                artifact_json=artifact.model_dump_json(exclude={"attachments": {"__all__": {"data"}}}),
                result_json=result.model_dump_json())
            verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
            return JSONResponse({"artifact_id": artifact.artifact_id, "kind": kind, "verdict": verdict,
                                 "score": result.score})
        finally:
            store.close()

    return await run_in_threadpool(_process)


@router.post("/extract", response_model=FactsVersion)
def extract_endpoint(req: ExtractRequest) -> dict:
    from roles.guardrail.main import detect_transaction
    store = open_session_store()
    try:
        if store.get_session(req.session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        if not session_evidence(store, req.session_id):
            raise HTTPException(status_code=400, detail="no evidence yet: upload screenshots/text first")
        cfg = settings.effective()
        chosen_model = (
            (cfg.assistant.extract_model or cfg.assistant.model)
            if cfg.assistant.backend in PROVIDERS
            else cfg.assistant.model
        )
        try:
            saved = extract_session(store, req.session_id, make_client(cfg), chosen_model)
        except ValueError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {**saved, "findings": detect_transaction(saved["facts"])}
    finally:
        store.close()


@router.get("/extract/{session_id}", response_model=list[FactsVersion])
def facts_history(session_id: str) -> list[dict]:
    from roles.guardrail.main import detect_transaction
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        return [{**v, "findings": detect_transaction(TransactionFacts.model_validate(v["facts"]))}
                for v in store.get_facts(session_id)]
    finally:
        store.close()
