"""Multichannel ingest: turn a screenshot (or a bare URL) into a universal artifact.

A screenshot of a WhatsApp smishing message, an Instagram DM, or a fake web page becomes the
**same** :class:`~intake.schema.EmailArtifact` an ``.eml`` produces, so every existing
analyzer (URL, brand, NLP/pretext, scam-patterns, threat-intel) runs over it unchanged.

The OCR is "intelligent" in a few concrete ways, all best-effort and degrading gracefully:

- **Structured detections.** Each engine returns tokens (text + bbox + confidence), not a flat
  string, which lets us drop low-confidence noise, rebuild human reading order, and attribute a
  sender from the chat header.
- **Dark-mode aware.** White-on-dark chat themes are auto-inverted before thresholding.
- **QR decoding (quishing).** QR codes in the image are decoded (OpenCV, no extra dependency)
  and their URLs flow into the URL/brand/intel analyzers.
- **Confidence carried forward.** A robust median confidence is stored; the pipeline dampens
  downstream findings when OCR quality is poor rather than passing garbage as certainty.
- **Fuzzy URL correction, validated.** Classic OCR confusions (``rn``->``m``, ``0``<->``o``,
  ``1``<->``l``) are repaired, but a corrected variant is only kept if it resolves to a real
  registrable domain.

Everything heavy (OpenCV, the OCR engines) is optional and guarded: :func:`ingest_text` and
:func:`ingest_url` run on the base install; :func:`ingest_image` raises a clear, actionable error
when no OCR engine is installed.
"""

from __future__ import annotations

import hashlib
import os
import re
from statistics import median
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from assessor.main import analyze_artifact, analyze_bytes
from assessor.schema import AnalysisResult
from core import settings_store
from core.config import Config
from core.domains import registered_domain
from core.logging import get_logger
from intake.parser import parse_bytes
from intake.ocr_layout import chat_turns, reading_order, sender_hint
from intake.schema import ChatTurn, EmailArtifact, OcrBox, OcrResult, OcrToken, SourceType, UrlItem
from store.main import MEDIA_DIR, open_session_store, remember

log = get_logger("ocr_ingest")
router = APIRouter(tags=["intake"])

# Loose enough to catch OCR-mangled hosts (digit-corrupted TLDs like 'c0m'), but the TLD must
# START with a letter so prices ('1.99') and versions ('18.00') are not mistaken for domains.
# Structured as bounded labels (<=8 labels, each <=63 chars, path <=2048) so a long delimiter-
# free token cannot trigger catastrophic (quadratic) backtracking — a DoS on adversarial OCR/paste.
_URL_RE = re.compile(
    r"""(?xi)\b((?:https?://|www\.)?(?:[a-z0-9](?:[a-z0-9\-]{0,62})?\.){1,8}[a-z][a-z0-9]{1,24}(?:/[^\s<>"'\)\]}]{0,2048})?)""")
# Hard cap on text scanned for entities — OCR of a dense image (or a pasted blob) can be huge.
MAX_INGEST_CHARS = 20000
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?(?:\d[\s.\-]?){6,12}\d(?!\d)")
_HANDLE_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9_.]{2,30})")

# OCR confusions to try when a token doesn't look like a valid domain yet.
_OCR_FIXES = [("rn", "m"), ("0", "o"), ("1", "l"), ("|", "l"), ("5", "s"), ("vv", "w")]
_TESS_LANG = {"vi": "vie", "en": "eng"}
MAX_UPLOAD = 30 * 1024 * 1024  # 30 MiB
_IMAGE_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")


# --------------------------------------------------------------------------- #
# Entity extraction (+ fuzzy URL correction)
# --------------------------------------------------------------------------- #
def _fix_url(raw: str, host: str) -> Optional[str]:
    """Return ``raw`` with an OCR-corrected host that resolves to a real registrable domain, else None.

    Applied even when the raw host already 'looks like' a domain, because OCR often turns a real
    domain into a *different, still-valid-looking* one (``rnicrosoft.com`` for ``microsoft.com``,
    ``paypa1.com`` for ``paypal.com``). We keep both raw and fixed so the URL/brand analyzers can
    score whichever is the real destination — but we only emit the correction when it validates
    to a registrable domain, so noise corrections that resolve to nothing are dropped.
    """
    fixed = host
    for bad, good in _OCR_FIXES:
        fixed = fixed.replace(bad, good)
    tld = fixed.rsplit(".", 1)[-1]
    if fixed == host or "." not in fixed or not (2 <= len(tld) <= 24 and tld.isalpha()):
        return None
    return raw.replace(host, fixed, 1) if registered_domain(fixed) else None


def extract_entities(text: str) -> dict:
    """Extract URLs (raw + OCR-corrected), phones and handles from noisy text."""
    text = (text or "")[:MAX_INGEST_CHARS]  # bound work on huge OCR/paste blobs
    urls: list[str] = []
    seen: set[str] = set()
    for m in _URL_RE.finditer(text):
        raw = m.group(1).rstrip(".,;:!?)")
        host = raw.split("//", 1)[-1].split("/", 1)[0].lower()
        for cand in (raw, _fix_url(raw, host)):
            if cand and cand not in seen:
                seen.add(cand)
                urls.append(cand)
    phones = [m.group(0).strip() for m in _PHONE_RE.finditer(text)
              if 6 <= len(re.sub(r"\D", "", m.group(0))) <= 15]
    handles = [f"@{m.group(1)}" for m in _HANDLE_RE.finditer(text)]
    return {"urls": urls, "phones": list(dict.fromkeys(phones)), "handles": list(dict.fromkeys(handles))}


def _url_item(url: str, source: str) -> UrlItem:
    href = url if "://" in url else f"http://{url}"
    return UrlItem(href=href, source=source, host=href.split("://", 1)[-1].split("/", 1)[0].lower(),
                   scheme=href.split("://", 1)[0])


# --------------------------------------------------------------------------- #
# Artifact construction
# --------------------------------------------------------------------------- #
def _artifact_from_text(
    text: str,
    source_type: SourceType,
    *,
    image_sha256: Optional[str] = None,
    ocr_engine: Optional[str] = None,
    ocr_confidence: Optional[float] = None,
    ocr_theme: Optional[str] = None,
    sender: Optional[str] = None,
    raw_size: int = 0,
) -> EmailArtifact:
    ent = extract_entities(text)
    seed = (image_sha256 or "") + text
    return EmailArtifact(
        artifact_id=hashlib.sha256(seed.encode("utf-8", "ignore")).hexdigest()[:16],
        source_format="image" if image_sha256 else ("url" if source_type == SourceType.URL else "text"),
        source_type=source_type,
        body_text=text or None,
        urls=[_url_item(u, "ocr") for u in ent["urls"]],
        phones=ent["phones"],
        handles=ent["handles"],
        image_sha256=image_sha256,
        ocr_engine=ocr_engine,
        ocr_confidence=ocr_confidence,
        ocr_theme=ocr_theme,
        sender_hint=sender,
        raw_size=raw_size,
        parse_warnings=([] if ocr_engine or source_type == SourceType.URL else ["no OCR engine used (text supplied directly)"]),
    )


def evidence_text(art) -> str:
    """Screenshot -> one '[side] text' line per turn; anything else -> subject + body as-is."""
    if art.turns:
        return "\n".join(f"[{t.side}] {line}" for t in art.turns for line in t.text.split("\n"))
    return "\n".join(p for p in (art.subject, art.body_text) if p)


def ingest_text(text: str, source_type: SourceType = SourceType.CHAT) -> EmailArtifact:
    """Build an artifact from already-extracted text (pasted content / tests). No OCR."""
    return _artifact_from_text(text, source_type, raw_size=len(text.encode("utf-8", "ignore")))


def ingest_url(url: str) -> EmailArtifact:
    """Build an artifact from a bare URL the user pasted."""
    art = _artifact_from_text(url, SourceType.URL, raw_size=len(url))
    if not art.urls:  # ensure the URL is present even if it didn't match the loose regex
        art.urls = [_url_item(url, "user")]
    return art


def ingest_image(data: bytes, source_type: SourceType, config: Config) -> EmailArtifact:
    """OCR a screenshot into an artifact. Requires an installed OCR engine (optional extra)."""
    image_sha256 = hashlib.sha256(data).hexdigest()

    image, theme = _preprocess(data, config) if config.ocr.preprocess else (data, "unknown")
    ocr = _run_ocr(image, config, theme, data)
    if ocr.engine is None:
        raise RuntimeError(
            "OCR needs an engine: enable Datalab OCR in Settings (network + DATALAB_API_KEY), "
            "or install a local one (pytesseract + Tesseract, or EasyOCR). Pasted text works without OCR."
        )

    width, height = _image_size(image, data)
    sender = sender_hint(ocr.tokens, height)
    artifact = _artifact_from_text(
        ocr.text, source_type, image_sha256=image_sha256,
        ocr_engine=ocr.engine, ocr_confidence=ocr.mean_confidence, ocr_theme=ocr.theme,
        sender=sender, raw_size=len(data),
    )
    artifact.turns = [ChatTurn(side=s, text=t) for s, t in chat_turns(ocr.tokens, width)]
    if width and height:
        artifact.ocr_boxes = [OcrBox(text=t.text, x=round(t.bbox[0] / width, 4), y=round(t.bbox[1] / height, 4),
                                     w=round(t.bbox[2] / width, 4), h=round(t.bbox[3] / height, 4))
                              for t in ocr.tokens]
    if config.ocr.enable_qr:
        _merge_qr_urls(artifact, _decode_qr(data, config))
    _merge_sender(artifact, sender)
    return artifact


def _merge_qr_urls(artifact: EmailArtifact, qr_strings: list[str]) -> None:
    """Add URLs recovered from decoded QR codes as UrlItem(source='qr')."""
    if not qr_strings:
        return
    existing = {u.href for u in artifact.urls}
    added = 0
    for s in qr_strings:
        candidates = extract_entities(s)["urls"]
        if not candidates and ("://" in s or "." in s):
            candidates = [s.strip()]
        for c in candidates:
            item = _url_item(c, "qr")
            if item.href in existing:
                continue
            artifact.urls.append(item)
            existing.add(item.href)
            added += 1
    if added:
        artifact.parse_warnings.append(f"{added} URL(s) recovered from QR code(s)")


def _merge_sender(artifact: EmailArtifact, sender: Optional[str]) -> None:
    """Fold an inferred sender (@handle / phone) into handles/phones so analyzers see it."""
    if not sender:
        return
    if sender.startswith("@"):
        if sender not in artifact.handles:
            artifact.handles.append(sender)
    elif len(re.sub(r"\D", "", sender)) >= 6:
        if sender not in artifact.phones:
            artifact.phones.append(sender)


# --------------------------------------------------------------------------- #
# Preprocessing + OCR engines (all optional, guarded)
# --------------------------------------------------------------------------- #
def _preprocess(data: bytes, config: Config):
    """Upscale / (invert if dark) / denoise / threshold with OpenCV. Returns (image, theme)."""
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_GRAYSCALE)
        if arr is None:
            return data, "unknown"
        h, w = arr.shape[:2]
        if max(h, w) < 1000:  # upscale small mobile screenshots
            scale = 1000 / max(h, w)
            arr = cv2.resize(arr, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_CUBIC)
        theme = "dark" if float(arr.mean()) < config.ocr.dark_luminance_threshold else "light"
        if theme == "dark":
            arr = cv2.bitwise_not(arr)  # white-on-dark -> dark-on-light for THRESH_BINARY
        arr = cv2.fastNlMeansDenoising(arr, h=10)
        arr = cv2.adaptiveThreshold(arr, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 11)
        return arr, theme
    except Exception as exc:  # noqa: BLE001 — preprocessing is best-effort
        log.debug("preprocess skipped: %s", exc)
        return data, "unknown"


def _image_size(image, data: bytes) -> tuple[Optional[int], Optional[int]]:
    """(width, height) px of the OCR'd image (token bbox space), for sender/bubble attribution."""
    shape = getattr(image, "shape", None)
    if shape:
        return int(shape[1]), int(shape[0])
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_GRAYSCALE)
        return (int(arr.shape[1]), int(arr.shape[0])) if arr is not None else (None, None)
    except Exception:  # noqa: BLE001
        return None, None


def _run_ocr(image, config: Config, theme: str, raw: bytes) -> OcrResult:
    """Try OCR engines in order, keep structured tokens, filter low-confidence, rebuild text."""
    langs = config.ocr.languages
    first_engine: Optional[str] = None
    for engine in config.ocr.engine_order:
        try:
            if engine == "datalab":
                if not config.cloud_ocr_allowed():
                    continue
                tokens = _datalab_tokens(raw, _image_size(image, raw))
            elif engine == "easyocr":
                tokens = _easyocr_tokens(image, langs)
            elif engine == "paddleocr":
                tokens = _paddle_tokens(image, langs)
            elif engine == "tesseract":
                tokens = _tesseract_tokens(image, langs, config)
            else:
                continue
        except ImportError:
            continue
        except Exception as exc:  # noqa: BLE001 — try the next engine
            log.warning("OCR engine %s failed: %s", engine, exc)
            continue

        if first_engine is None:
            first_engine = engine  # an engine actually executed
        kept = [t for t in tokens if t.conf is None or t.conf >= config.ocr.min_confidence]
        text = reading_order(kept)
        if text:
            confs = [t.conf for t in kept if t.conf is not None]
            return OcrResult(tokens=kept, text=text, mean_confidence=median(confs) if confs else None,
                             engine=engine, theme=theme)
    # An engine ran but found no usable text -> valid (empty) result, not "no engine".
    return OcrResult(engine=first_engine, theme=theme)


def _easyocr_tokens(image, langs: list[str]) -> list[OcrToken]:
    import easyocr  # type: ignore

    reader = easyocr.Reader(langs, gpu=False, verbose=False)
    out: list[OcrToken] = []
    for bbox, text, conf in reader.readtext(_as_ndarray(image)):
        out.append(OcrToken(text=text, bbox=_poly_to_box(bbox), conf=float(conf)))
    return out


def _paddle_tokens(image, langs: list[str]) -> list[OcrToken]:
    from paddleocr import PaddleOCR  # type: ignore

    ocr = PaddleOCR(use_angle_cls=True, lang=langs[0], show_log=False)
    out: list[OcrToken] = []
    for page in (ocr.ocr(_as_ndarray(image), cls=True) or []):
        for line in (page or []):
            bbox, (text, conf) = line[0], line[1]
            out.append(OcrToken(text=text, bbox=_poly_to_box(bbox), conf=float(conf)))
    return out


def _datalab_tokens(raw: bytes, size: tuple[Optional[int], Optional[int]]) -> list[OcrToken]:
    """Datalab cloud OCR (same SDK as master-thpt). Sends the original bytes, not the binarised copy.

    One token per layout block (≈ one chat bubble), rescaled into ``size`` so side attribution works.
    """
    import tempfile
    from concurrent.futures import ThreadPoolExecutor

    from datalab_sdk import ConvertOptions, DatalabClient  # type: ignore

    with tempfile.NamedTemporaryFile(suffix=".png") as f, ThreadPoolExecutor(1) as pool:
        f.write(raw)
        f.flush()
        result = pool.submit(
            DatalabClient(api_key=os.environ.get("DATALAB_API_KEY")).convert,
            file_path=f.name,
            options=ConvertOptions(output_format="json", mode="balanced",
                                   disable_image_extraction=True, disable_image_captions=True),
        ).result()
    return _datalab_blocks(result.json or {}, size)


def _datalab_blocks(doc: dict, size: tuple[Optional[int], Optional[int]]) -> list[OcrToken]:
    """Leaf blocks of Datalab JSON -> tokens; bbox ``[x0, y0, x1, y1]`` in page space -> ``(x, y, w, h)``."""
    import html as _html

    out: list[OcrToken] = []
    for page in doc.get("children") or []:
        px0, py0, px1, py1 = page.get("bbox") or (0, 0, 0, 0)
        sx = size[0] / (px1 - px0) if size[0] and px1 > px0 else 1.0
        sy = size[1] / (py1 - py0) if size[1] and py1 > py0 else 1.0

        def walk(block: dict) -> None:
            kids = block.get("children") or []
            if kids:
                for k in kids:
                    walk(k)
                return
            text = " ".join(_html.unescape(re.sub(r"<[^>]+>", " ", block.get("html") or "")).split())
            bbox = block.get("bbox")
            if text and bbox:
                x0, y0, x1, y1 = bbox
                out.append(OcrToken(text=text, conf=None, bbox=(
                    int((x0 - px0) * sx), int((y0 - py0) * sy), int((x1 - x0) * sx), int((y1 - y0) * sy))))

        for block in page.get("children") or []:
            walk(block)
    return out


def _tesseract_tokens(image, langs: list[str], config: Config) -> list[OcrToken]:
    import pytesseract  # type: ignore
    from pytesseract import Output  # type: ignore

    cmd = config.ocr.tesseract_cmd or os.environ.get("SCOP3_TESSERACT_CMD")
    if cmd:
        pytesseract.pytesseract.tesseract_cmd = cmd
    data = pytesseract.image_to_data(
        _as_pil(image), lang="+".join(_TESS_LANG.get(l, l) for l in langs), output_type=Output.DICT)
    out: list[OcrToken] = []
    for i in range(len(data.get("text", []))):
        text = (data["text"][i] or "").strip()
        if not text:
            continue
        try:
            c = float(data["conf"][i])
        except (ValueError, TypeError):
            c = -1.0
        out.append(OcrToken(
            text=text,
            bbox=(int(data["left"][i]), int(data["top"][i]), int(data["width"][i]), int(data["height"][i])),
            conf=None if c < 0 else c / 100.0,
        ))
    return out


def _poly_to_box(poly) -> tuple[int, int, int, int]:
    xs = [p[0] for p in poly]
    ys = [p[1] for p in poly]
    x, y = int(min(xs)), int(min(ys))
    return x, y, int(max(xs) - min(xs)), int(max(ys) - min(ys))


def _decode_qr(data: bytes, config: Config) -> list[str]:
    """Decode QR codes from the ORIGINAL colour image (thresholding destroys finder patterns)."""
    if config.ocr.decode_qr_lib == "pyzbar":
        try:
            from io import BytesIO

            from PIL import Image  # type: ignore
            from pyzbar.pyzbar import decode as zbar_decode  # type: ignore

            out = [r.data.decode("utf-8", "replace") for r in zbar_decode(Image.open(BytesIO(data)))]
            return [s for s in out if s]
        except Exception as exc:  # noqa: BLE001 — fall through to OpenCV
            log.debug("pyzbar QR decode failed: %s", exc)
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            return []
        ok, decoded, _points, _ = cv2.QRCodeDetector().detectAndDecodeMulti(img)
        return [s for s in (decoded or []) if s] if ok else []
    except Exception as exc:  # noqa: BLE001 — best-effort
        log.debug("OpenCV QR decode failed: %s", exc)
        return []


def _as_ndarray(image):
    try:
        import numpy as np  # type: ignore
        if isinstance(image, (bytes, bytearray)):
            import cv2  # type: ignore
            return cv2.imdecode(np.frombuffer(image, np.uint8), cv2.IMREAD_COLOR)
        return image
    except Exception:  # noqa: BLE001
        return image


def _as_pil(image):
    from io import BytesIO

    from PIL import Image  # type: ignore
    if isinstance(image, (bytes, bytearray)):
        return Image.open(BytesIO(image))
    try:
        return Image.fromarray(image)
    except Exception:  # noqa: BLE001
        return image


# --------------------------------------------------------------------------- #
# Endpoints: upload -> intake -> full static chain (assessor). Ported from scop3/api/app.py.
# --------------------------------------------------------------------------- #

def _respond(artifact: EmailArtifact, result: AnalysisResult) -> JSONResponse:
    remember(artifact, result)
    payload = {"id": artifact.artifact_id, "result": result.model_dump(mode="json")}
    if artifact.image_sha256:  # OCR metadata (not part of the AnalysisResult)
        payload["ocr"] = {
            "engine": artifact.ocr_engine, "confidence": artifact.ocr_confidence,
            "theme": artifact.ocr_theme, "sender_hint": artifact.sender_hint,
        }
    return JSONResponse(payload)


@router.post("/analyze")
async def analyze(file: UploadFile = File(...)) -> JSONResponse:
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail=f"file exceeds {MAX_UPLOAD} bytes")
    try:
        artifact, result = analyze_bytes(raw, settings_store.CONFIG, source_path=file.filename)
    except Exception as exc:  # noqa: BLE001
        log.exception("analysis failed")
        raise HTTPException(status_code=422, detail=f"could not analyze: {exc}") from exc
    return _respond(artifact, result)


@router.post("/scan/url")
async def scan_url(url: str = Form(...)) -> JSONResponse:
    url = (url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="empty url")
    try:
        artifact = ingest_url(url)
        result = analyze_artifact(artifact, settings_store.CONFIG)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not analyze url: {exc}") from exc
    return _respond(artifact, result)


@router.post("/scan/image")
async def scan_image(file: UploadFile = File(...)) -> JSONResponse:
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail=f"file exceeds {MAX_UPLOAD} bytes")
    try:
        artifact = ingest_image(raw, SourceType.CHAT, settings_store.CONFIG)
    except RuntimeError as exc:  # no OCR engine installed — actionable, not a 500
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not OCR image: {exc}") from exc
    return _respond(artifact, analyze_artifact(artifact, settings_store.CONFIG))


@router.post("/cases/{session_id}/evidence")
async def add_evidence(session_id: str, file: Optional[UploadFile] = File(None),
                       text: Optional[str] = Form(None), url: Optional[str] = Form(None)) -> JSONResponse:
    """Add ONE piece of evidence to a case: a file (screenshot / .eml / .txt), pasted text, or a URL.

    Each is normalised by its own intake path, analysed on its own, and stored with both the tagged
    text (for the extractor) and the full structured artifact. A URL is analysed statically — it is
    never visited. Works without the chat assistant.
    """
    given = [x for x in (file, (text or "").strip(), (url or "").strip()) if x]
    if len(given) != 1:
        raise HTTPException(status_code=400, detail="send exactly one of: file, text, url")
    cfg = settings_store.effective()
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        bytes_ref = None
        if url and url.strip():
            artifact, kind, name = ingest_url(url.strip()), "url", url.strip()[:200]
        elif text and text.strip():
            artifact, kind, name = ingest_text(text.strip(), SourceType.CHAT), "text", "pasted text"
        else:
            raw = await file.read()
            if not raw:
                raise HTTPException(status_code=400, detail="empty upload")
            if len(raw) > min(MAX_UPLOAD, cfg.assistant.max_upload_bytes):
                raise HTTPException(status_code=413, detail="file too large")
            name = file.filename or "upload"
            lname, ctype = name.lower(), (file.content_type or "").lower()
            if ctype.startswith("image/") or lname.endswith(_IMAGE_EXT):
                try:
                    artifact = ingest_image(raw, SourceType.CHAT, cfg)
                except RuntimeError as exc:  # no OCR engine installed
                    raise HTTPException(status_code=501, detail=str(exc)) from exc
                kind = "image"
                MEDIA_DIR.mkdir(parents=True, exist_ok=True)
                ref = MEDIA_DIR / f"{artifact.artifact_id}.img"
                ref.write_bytes(raw)
                bytes_ref = str(ref)
            elif lname.endswith((".eml", ".msg")):
                artifact, kind = parse_bytes(raw, source_path=name), "eml"
            else:
                artifact, kind = ingest_text(raw.decode("utf-8", "replace"), SourceType.CHAT), "text"
        result = analyze_artifact(artifact, cfg)
        remember(artifact, result)
        store.add_attachment(
            session_id, artifact.artifact_id, name, kind, sha256=artifact.image_sha256, bytes_ref=bytes_ref,
            text=evidence_text(artifact),
            artifact_json=artifact.model_dump_json(exclude={"attachments": {"__all__": {"data"}}}))
        verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
        return JSONResponse({"artifact_id": artifact.artifact_id, "kind": kind, "verdict": verdict,
                             "score": result.score})
    finally:
        store.close()
