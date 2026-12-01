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

import base64
import hashlib
import inspect
import os
import re
import statistics
import struct
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from typing import Any, Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from assessor.main import analyze_artifact, analyze_bytes, record_evidence_intel
from assessor.schema import AnalysisResult
from common.runtime import cache_get, cache_set, http_post, http_post_local

_ORIG_HTTP_POST = http_post
from core import settings_store
from core.config import Config
from core.domains import registered_domain
from core.logging import get_logger
from core.textutils import fold_vi
from detectors.live_intel import reverse_image
from detectors.vision_inspect import inspect_product_image
from intake.audio import AUDIO_EXTENSIONS, ingest_audio
from intake.parser import parse_bytes
from intake.ocr_layout import chat_turns, reading_order, sender_hint
from intake.schema import ChatTurn, EmailArtifact, OcrBox, OcrResult, OcrToken, SourceType, UrlItem
from intake.vietqr import format_vietqr_line, parse_vietqr
from store.main import MEDIA_DIR, open_session_store, remember

log = get_logger("ocr_ingest")
router = APIRouter(tags=["intake"])
_RAPID_OCR = None

# Loose enough to catch OCR-mangled hosts (digit-corrupted TLDs like 'c0m'), but the TLD must
# START with a letter so prices ('1.99') and versions ('18.00') are not mistaken for domains.
# Structured as bounded labels (<=8 labels, each <=63 chars, path <=2048) so a long delimiter-
# free token cannot trigger catastrophic (quadratic) backtracking — a DoS on adversarial OCR/paste.
_URL_RE = re.compile(
    r"""(?xi)(?<![a-z0-9.\-])((?:https?://|www\.)?(?:[a-z0-9](?:[a-z0-9\-]{0,62})?\.){1,8}[a-z][a-z0-9]{1,24}(?:/[^\s<>"'\)\]}]{0,2048})?)""")
# Hard cap on text scanned for entities — OCR of a dense image (or a pasted blob) can be huge.
MAX_INGEST_CHARS = 20000
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?(?:\d[\s.\-]?){6,12}\d(?!\d)")
_HANDLE_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9_.]{2,30})")
_EMAIL_RE = re.compile(r"(?<![/\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _is_phone(raw: str) -> bool:
    d = re.sub(r"\D", "", raw)
    if d.startswith("84") and not raw.startswith("0"):
        return len(d) in (11, 12)
    if d.startswith("0"):
        return len(d) == 10 or (len(d) == 11 and d.startswith("02"))
    if d.startswith(("1800", "1900")):
        return 8 <= len(d) <= 10
    return raw.startswith("+") and 8 <= len(d) <= 15
_PROVINCES = (
    "hcm|ho chi minh|sai gon|ha noi|da nang|hai phong|can tho|an giang|ba ria vung tau|vung tau|bac giang|bac kan|"
    "bac lieu|bac ninh|ben tre|binh dinh|binh duong|binh phuoc|binh thuan|ca mau|cao bang|dak ?lak|dak ?nong|"
    "dien bien|dong nai|dong thap|gia lai|ha giang|ha nam|ha tinh|hai duong|hau giang|hoa binh|hung yen|khanh hoa|"
    "kien giang|kon tum|lai chau|lam dong|lang son|lao cai|long an|nam dinh|nghe an|ninh binh|ninh thuan|phu tho|"
    "phu yen|quang binh|quang nam|quang ngai|quang ninh|quang tri|soc trang|son la|tay ninh|thai binh|thai nguyen|"
    "thanh hoa|thua thien hue|hue|tien giang|tra vinh|tuyen quang|vinh long|vinh phuc|yen bai")
_ADDRESS_RE = re.compile(
    r"(?<![\w/])\d+[a-z]?(?:/\d+[a-z]?)*[ \t]+[a-z][\w.]*(?:[ \t]+[\w.]+){1,5}?"
    r"(?:[ \t]*[,-][ \t]*[^,\n-]{1,30}?){0,4}?[ \t]*[,-][ \t]*"
    rf"(?:(?:tp|thanh pho|tinh)\.?[ \t]*)?(?:{_PROVINCES})\b")
_PIN_RE = re.compile(r"📍[ \t]*([^\n]+)(?:\n[ \t]*\(([^\n)]*)\))?")
_MAX_ADDRESSES = 3

# OCR confusions to try when a token doesn't look like a valid domain yet.
_OCR_FIXES = [("rn", "m"), ("0", "o"), ("1", "l"), ("|", "l"), ("5", "s"), ("vv", "w")]
MAX_UPLOAD = 30 * 1024 * 1024  # 30 MiB
_MAX_IMAGE_PIXELS = 25_000_000
_IMAGE_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")
_QR_DOMAIN_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?::\d+)?(?:/.*)?$", re.IGNORECASE)


def _header_image_size(raw: bytes) -> Optional[tuple[int, int]]:
    """Pure-Python header dimension reader (PNG/GIF/BMP/JPEG/WEBP) when Pillow is absent."""
    if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
        return struct.unpack(">II", raw[16:24])
    if len(raw) >= 10 and raw[:6] in (b"GIF87a", b"GIF89a"):
        return struct.unpack("<HH", raw[6:10])
    if len(raw) >= 26 and raw[:2] == b"BM":
        w, h = struct.unpack("<ii", raw[18:26])
        return abs(w), abs(h)
    if len(raw) >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunk = raw[12:16]
        if chunk == b"VP8X":
            w = 1 + int.from_bytes(raw[24:27], "little")
            h = 1 + int.from_bytes(raw[27:30], "little")
            return w, h
        if chunk == b"VP8L":
            bits = int.from_bytes(raw[21:25], "little")
            return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
        if chunk == b"VP8 ":
            w, h = struct.unpack("<HH", raw[26:30])
            return w & 0x3FFF, h & 0x3FFF
    if len(raw) >= 4 and raw[:2] == b"\xff\xd8":
        i = 2
        sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
        while i + 4 <= len(raw):
            if raw[i] != 0xFF:
                i += 1
                continue
            while i < len(raw) and raw[i] == 0xFF:
                i += 1
            if i >= len(raw):
                break
            marker = raw[i]
            i += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > len(raw):
                break
            seg_len = struct.unpack(">H", raw[i : i + 2])[0]
            if marker in sof_markers and i + 7 <= len(raw):
                h, w = struct.unpack(">HH", raw[i + 3 : i + 7])
                return w, h
            if seg_len < 2:
                break
            i += seg_len
    return None


def _check_image_pixels(raw: bytes, max_pixels: int = _MAX_IMAGE_PIXELS) -> None:
    """Validate image header dimensions before OpenCV decodes; reject pixel bombs."""
    dims: Optional[tuple[int, int]] = None
    try:
        from PIL import Image  # type: ignore

        try:
            with Image.open(BytesIO(raw)) as img:
                dims = img.size
        except Image.DecompressionBombError as exc:
            raise ValueError("Ảnh quá lớn (vượt giới hạn 25 MP).") from exc
        except Exception:  # noqa: BLE001 — non-image or corrupt bytes degrade downstream
            return
    except ImportError:
        dims = _header_image_size(raw)
    if dims is not None and dims[0] * dims[1] > max_pixels:
        raise ValueError(f"Ảnh quá lớn ({dims[0]}×{dims[1]} px, vượt giới hạn 25 MP).")


async def _read_upload_bounded(file: UploadFile, max_bytes: int, empty_msg: str = "empty upload") -> bytes:
    """Read an uploaded file in 64 KiB chunks, aborting immediately if size exceeds ``max_bytes``."""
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
    for m in _URL_RE.finditer(_EMAIL_RE.sub(lambda e: " " * len(e.group()), text)):
        raw = m.group(1).rstrip(".,;:!?)")
        host = raw.split("//", 1)[-1].split("/", 1)[0].lower()
        for cand in (raw, _fix_url(raw, host)):
            if cand and cand not in seen:
                seen.add(cand)
                urls.append(cand)
    phones = [m.group(0).strip() for m in _PHONE_RE.finditer(text) if _is_phone(m.group(0).strip())]
    handles = [f"@{m.group(1)}" for m in _HANDLE_RE.finditer(text)]
    emails = [m.group(0) for m in _EMAIL_RE.finditer(text)]
    return {"urls": urls, "phones": list(dict.fromkeys(phones)), "handles": list(dict.fromkeys(handles)),
            "emails": list(dict.fromkeys(emails))}


def extract_addresses(text: str) -> list[str]:
    """Street addresses and 📍 locations, skipping the buyer's own [right] lines."""
    text = "\n".join(ln for ln in (text or "")[:MAX_INGEST_CHARS].splitlines() if not ln.lstrip().startswith("[right]"))
    found: list[str] = []
    for m in _PIN_RE.finditer(text):
        head = re.split(r"[\u2000-\U0010ffff]", m.group(1), maxsplit=1)[0]
        found.append(", ".join(x.strip(" ,") for x in (head, m.group(2) or "") if x.strip(" ,")))
    folded, nfc = fold_vi(text)
    found += [nfc[m.start():m.end()] for m in _ADDRESS_RE.finditer(folded.lower())]
    out: dict[str, str] = {}
    for a in found:
        a = " ".join(a.split())
        out.setdefault(fold_vi(a)[0].lower(), a)
    return [a for a in out.values() if a][:_MAX_ADDRESSES]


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
        addresses=extract_addresses(text),
        handles=ent["handles"],
        emails=ent["emails"],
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
        base = "\n".join(f"[{t.side}] {line}" for t in art.turns for line in t.text.split("\n"))
    else:
        base = "\n".join(p for p in (art.subject, art.body_text) if p)
    vietqr = getattr(art, "vietqr", None)
    if vietqr:
        qr_lines = "\n".join(format_vietqr_line(q) for q in vietqr)
        return f"{base}\n{qr_lines}" if base else qr_lines
    return base


def looks_like_product(artifact: EmailArtifact) -> bool:
    return len((artifact.body_text or "").split()) < 12 and not artifact.phones


def ingest_text(text: str, source_type: SourceType = SourceType.CHAT) -> EmailArtifact:
    """Build an artifact from already-extracted text (pasted content / tests). No OCR."""
    return _artifact_from_text(text, source_type, raw_size=len(text.encode("utf-8", "ignore")))


def ingest_url(url: str) -> EmailArtifact:
    """Build an artifact from a bare URL the user pasted."""
    art = _artifact_from_text(url, SourceType.URL, raw_size=len(url))
    if not art.urls:  # ensure the URL is present even if it didn't match the loose regex
        art.urls = [_url_item(url, "user")]
    return art


def ingest_image(
    data: bytes,
    source_type: SourceType,
    config: Config,
    *,
    skip_cloud_ocr: bool = False,
) -> EmailArtifact:
    """OCR a screenshot into an artifact. Requires an installed OCR engine (optional extra)."""
    _check_image_pixels(data)
    image_sha256 = hashlib.sha256(data).hexdigest()

    image, theme = _preprocess(data, config) if config.ocr.preprocess else (data, "unknown")
    qr_strings = _decode_qr(data, config) if config.ocr.enable_qr else []
    ocr = _run_ocr(image, config, theme, data, sha256=image_sha256, skip_cloud_ocr=skip_cloud_ocr)
    if ocr.engine is None:
        has_qr_payload = any(
            parse_vietqr(s) is not None or bool(extract_entities(s)["urls"]) or "://" in s
            for s in qr_strings
        )
        if qr_strings and has_qr_payload:
            ocr = OcrResult(text="", engine="qr_only", theme=theme, warnings=ocr.warnings)
        elif skip_cloud_ocr:
            ocr = OcrResult(text="", engine="skipped_product", theme=theme, warnings=ocr.warnings)
        elif ocr.warnings:
            ocr = OcrResult(text="", engine="datalab_fallback", theme=theme, warnings=ocr.warnings)
        else:
            raise RuntimeError(
                "OCR needs Datalab (turn on network access and Datalab OCR in Settings and set DATALAB_API_KEY) "
                "or Local OCR (pip install -r backend/requirements-local.txt / Ollama Vision). "
                "Pasted text works without OCR."
            )

    width, height = _image_size(image, data)
    sender = sender_hint(ocr.tokens, height)
    artifact = _artifact_from_text(
        ocr.text, source_type, image_sha256=image_sha256,
        ocr_engine=ocr.engine, ocr_confidence=ocr.mean_confidence, ocr_theme=ocr.theme,
        sender=sender, raw_size=len(data),
    )
    if ocr.warnings:
        artifact.parse_warnings.extend(ocr.warnings)
    artifact.turns = [ChatTurn(side=s, text=t) for s, t in chat_turns(ocr.tokens, width)]
    if width and height:
        artifact.ocr_boxes = [OcrBox(text=t.text, x=round(t.bbox[0] / width, 4), y=round(t.bbox[1] / height, 4),
                                     w=round(t.bbox[2] / width, 4), h=round(t.bbox[3] / height, 4))
                              for t in ocr.tokens]
    if config.ocr.enable_qr:
        remaining = _merge_vietqr(artifact, qr_strings)
        _merge_qr_urls(artifact, remaining)
    _merge_sender(artifact, sender)
    return artifact


def _merge_vietqr(artifact: EmailArtifact, qr_strings: list[str]) -> list[str]:
    """Decode VietQR / MoMo payment QR strings onto ``artifact.vietqr`` and return remaining strings."""
    if not qr_strings:
        return []
    existing = {
        (q.get("bank_bin"), q.get("account_number"), q.get("amount_vnd"), q.get("purpose"))
        for q in artifact.vietqr
    }
    remaining: list[str] = []
    added = 0
    for s in qr_strings:
        parsed = parse_vietqr(s)
        if parsed is None:
            remaining.append(s)
            continue
        key = (parsed.get("bank_bin"), parsed.get("account_number"), parsed.get("amount_vnd"), parsed.get("purpose"))
        if key not in existing:
            artifact.vietqr.append(parsed)
            existing.add(key)
            added += 1
    if added:
        artifact.parse_warnings.append(f"{added} VietQR payment code(s) decoded")
    return remaining


def _merge_qr_urls(artifact: EmailArtifact, qr_strings: list[str]) -> None:
    """Add URLs recovered from decoded QR codes as UrlItem(source='qr')."""
    if not qr_strings:
        return
    existing = {u.href for u in artifact.urls}
    added = 0
    for s in qr_strings:
        s_clean = s.strip()
        candidates = extract_entities(s_clean)["urls"]
        if not candidates and not any(ch.isspace() for ch in s_clean) and (
            "://" in s_clean or bool(_QR_DOMAIN_RE.match(s_clean))
        ):
            candidates = [s_clean]
        for c in candidates:
            item = _url_item(c, "qr")
            if item.href in existing:
                continue
            artifact.urls.append(item)
            existing.add(item.href)
            added += 1
    if added:
        artifact.parse_warnings.append(f"{added} URL(s) recovered from QR code(s)")


def refresh_entities(artifact: EmailArtifact) -> EmailArtifact:
    if artifact.source_format in ("image", "text", "audio") and artifact.body_text:
        ent = extract_entities(artifact.body_text)
        artifact.urls = [u for u in artifact.urls if u.source != "ocr"] + [_url_item(u, "ocr") for u in ent["urls"]]
        artifact.phones = ent["phones"]
        artifact.emails = ent["emails"]
        artifact.addresses = extract_addresses(artifact.body_text)
        _merge_sender(artifact, artifact.sender_hint)
    return artifact


def _merge_sender(artifact: EmailArtifact, sender: Optional[str]) -> None:
    """Fold an inferred sender (@handle / phone) into handles/phones so analyzers see it."""
    if not sender:
        return
    if sender.startswith("@"):
        if sender not in artifact.handles:
            artifact.handles.append(sender)
    elif re.fullmatch(r"\+?[\d\s.()-]+", sender) and len(re.sub(r"\D", "", sender)) >= 6:
        if sender not in artifact.phones:
            artifact.phones.append(sender)


# --------------------------------------------------------------------------- #
# Preprocessing + OCR engines (all optional, guarded)
# --------------------------------------------------------------------------- #
def _preprocess(data: bytes, config: Config):
    """Upscale / (invert if dark) / denoise / threshold with OpenCV. Returns (image, theme)."""
    _check_image_pixels(data)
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


def _rapidocr_tokens(
    raw: bytes, size: tuple[Optional[int], Optional[int]]
) -> Optional[tuple[list[OcrToken], Optional[float]]]:
    global _RAPID_OCR
    _check_image_pixels(raw)
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore
        from rapidocr_onnxruntime import RapidOCR  # type: ignore

        if _RAPID_OCR is None:
            _RAPID_OCR = RapidOCR()
        img = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            return None
        result, _ = _RAPID_OCR(img)
        if not result:
            return None
        ih, iw = img.shape[:2]
        sx = size[0] / iw if size[0] and iw else 1.0
        sy = size[1] / ih if size[1] and ih else 1.0
        tokens: list[OcrToken] = []
        confs: list[float] = []
        for item in result:
            if len(item) < 2:
                continue
            box, raw_text = item[0], item[1]
            conf_raw = item[2] if len(item) > 2 else None
            text = str(raw_text or "").strip()
            if not text or not box:
                continue
            xs = [p[0] for p in box]
            ys = [p[1] for p in box]
            x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
            conf = float(conf_raw) if conf_raw is not None else None
            if conf is not None:
                confs.append(conf)
            tokens.append(OcrToken(
                text=text,
                bbox=(int(x0 * sx), int(y0 * sy), int((x1 - x0) * sx), int((y1 - y0) * sy)),
                conf=conf,
            ))
        if not tokens:
            return None
        med = statistics.median(confs) if confs else None
        return tokens, med
    except Exception as exc:  # noqa: BLE001
        log.debug("rapidocr skipped: %s", exc)
        return None


def _tesseract_tokens(
    image, raw: bytes, size: tuple[Optional[int], Optional[int]]
) -> Optional[tuple[list[OcrToken], Optional[float]]]:
    try:
        import pytesseract  # type: ignore
        from PIL import Image  # type: ignore

        pil_img = Image.open(BytesIO(raw))
        try:
            data = pytesseract.image_to_data(pil_img, lang="vie+eng", output_type=pytesseract.Output.DICT)
        except pytesseract.TesseractError:
            data = pytesseract.image_to_data(pil_img, lang="eng", output_type=pytesseract.Output.DICT)
        pw, ph = pil_img.size
        sx = size[0] / pw if size[0] and pw and size[0] != pw else 1.0
        sy = size[1] / ph if size[1] and ph and size[1] != ph else 1.0
        texts = data.get("text") or []
        confs_raw = data.get("conf") or []
        lefts = data.get("left") or []
        tops = data.get("top") or []
        widths = data.get("width") or []
        heights = data.get("height") or []
        tokens: list[OcrToken] = []
        confs: list[float] = []
        for i, raw_text in enumerate(texts):
            text = str(raw_text or "").strip()
            if not text:
                continue
            try:
                conf_num = float(confs_raw[i])
            except (IndexError, TypeError, ValueError):
                continue
            if int(conf_num) < 0:
                continue
            conf = max(0.0, min(1.0, conf_num / 100.0))
            confs.append(conf)
            tokens.append(OcrToken(
                text=text,
                bbox=(int(lefts[i] * sx), int(tops[i] * sy), int(widths[i] * sx), int(heights[i] * sy)),
                conf=conf,
            ))
        if not tokens:
            return None
        med = statistics.median(confs) if confs else None
        return tokens, med
    except Exception as exc:  # noqa: BLE001
        log.debug("tesseract skipped: %s", exc)
        return None


def _ollama_vision_ocr(raw: bytes, config: Config) -> Optional[str]:
    if not (
        config.assistant.backend == "ollama"
        and config.assistant.allow_vision
        and config.assistant.vision_model
        and config.assistant.base_url
        and (config.assistant.allow_network or settings_store.is_loopback_url(config.assistant.base_url))
    ):
        return None
    try:
        try:
            from common.runtime import prepare_vision_image
            img_bytes, _ = prepare_vision_image(raw, max_dim=1280, quality=85)
        except ImportError:
            img_bytes = raw
        url = f"{config.assistant.base_url.rstrip('/')}/api/chat"
        payload: dict[str, Any] = {
            "model": config.assistant.vision_model,
            "stream": False,
            "messages": [{
                "role": "user",
                "content": (
                    "Đọc và trích xuất nguyên văn toàn bộ chữ trong ảnh chụp này, "
                    "giữ nguyên số điện thoại, số tài khoản, giá tiền và đường link. "
                    "Chỉ trả về văn bản đọc được."
                ),
                "images": [base64.b64encode(img_bytes).decode("ascii")],
            }],
        }
        if config.assistant.vision_model.lower().startswith(("qwen3", "deepseek-r1", "qwq")):
            payload["think"] = False
        post_fn = (
            http_post_local
            if (not config.assistant.allow_network and http_post is _ORIG_HTTP_POST)
            else http_post
        )
        resp = post_fn(
            url,
            json=payload,
            timeout=(3.0, 45.0),
        )
        resp.raise_for_status()
        data = resp.json()
        txt = ((data.get("message") or {}).get("content") or "").strip()
        return txt or None
    except Exception as exc:  # noqa: BLE001
        log.debug("ollama vision ocr skipped: %s", exc)
        return None


def _ocr_from_cache(
    cached: Any,
    theme: str,
    warnings: Optional[list[str]] = None,
) -> Optional[OcrResult]:
    if not isinstance(cached, dict) or not cached.get("engine"):
        return None
    return OcrResult(
        tokens=[
            OcrToken(text=t["text"], bbox=tuple(t["bbox"]), conf=t.get("conf"))
            for t in cached.get("tokens") or []
        ],
        text=cached.get("text", ""),
        mean_confidence=cached.get("mean_confidence"),
        engine=cached["engine"],
        theme=theme,
        warnings=list(warnings or []),
    )


def _run_ocr(
    image,
    config: Config,
    theme: str,
    raw: bytes,
    *,
    sha256: str = "",
    skip_cloud_ocr: bool = False,
) -> OcrResult:
    cloud_ok = not skip_cloud_ocr and config.cloud_ocr_allowed()
    if sha256:
        if cloud_ok:
            cached = cache_get(config, "ocr", sha256)
            if isinstance(cached, dict) and cached.get("engine") == "datalab":
                hit = _ocr_from_cache(cached, theme)
                if hit is not None:
                    return hit
        else:
            cached = cache_get(config, "ocr", f"local:{sha256}")
            if not (isinstance(cached, dict) and cached.get("engine")) and not config.cloud_ocr_allowed():
                cached = cache_get(config, "ocr", sha256)
            hit = _ocr_from_cache(cached, theme)
            if hit is not None:
                return hit

    size = _image_size(image, raw)
    warnings: list[str] = []
    res_ocr: Optional[OcrResult] = None

    if cloud_ok:
        try:
            tokens = _datalab_tokens(raw, size)
            res_ocr = OcrResult(tokens=tokens, text=reading_order(tokens), engine="datalab", theme=theme)
        except Exception as exc:  # noqa: BLE001
            log.warning("datalab OCR failed, falling back: %s", exc)
            warnings.append(
                "Cloud OCR (Datalab) tạm lỗi/hết quota — hệ thống tự chuyển fallback để không gián đoạn phân tích VietQR/AI Vision/văn bản."
            )
        if res_ocr is None and sha256:
            cached_local = cache_get(config, "ocr", f"local:{sha256}")
            hit = _ocr_from_cache(cached_local, theme, warnings)
            if hit is not None:
                return hit

    if res_ocr is None:
        if (res := _rapidocr_tokens(raw, size)):
            res_ocr = OcrResult(
                tokens=res[0],
                text=reading_order(res[0]),
                mean_confidence=res[1],
                engine="rapidocr",
                theme=theme,
                warnings=warnings,
            )
        elif (res := _tesseract_tokens(image, raw, size)):
            res_ocr = OcrResult(
                tokens=res[0],
                text=reading_order(res[0]),
                mean_confidence=res[1],
                engine="tesseract",
                theme=theme,
                warnings=warnings,
            )
        elif (txt := _ollama_vision_ocr(raw, config)):
            res_ocr = OcrResult(
                tokens=[],
                text=txt,
                mean_confidence=None,
                engine="ollama_vision",
                theme=theme,
                warnings=warnings,
            )

    if res_ocr is not None:
        if res_ocr.engine in ("datalab", "rapidocr", "tesseract", "ollama_vision") and (res_ocr.tokens or res_ocr.text):
            base_key = sha256 or hashlib.sha256(raw).hexdigest()
            store_key = base_key if res_ocr.engine == "datalab" else f"local:{base_key}"
            cache_set(
                config,
                "ocr",
                store_key,
                {
                    "engine": res_ocr.engine,
                    "text": res_ocr.text,
                    "mean_confidence": res_ocr.mean_confidence,
                    "tokens": [{"text": t.text, "bbox": list(t.bbox), "conf": t.conf} for t in res_ocr.tokens],
                },
                ttl_seconds=None,
            )
        return res_ocr

    return OcrResult(theme=theme, warnings=warnings)


def _datalab_tokens(raw: bytes, size: tuple[Optional[int], Optional[int]]) -> list[OcrToken]:
    """Datalab cloud OCR (same SDK as master-thpt). Sends the original bytes, not the binarised copy.

    One token per layout block (≈ one chat bubble), rescaled into ``size`` so side attribution works.
    """
    import tempfile
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path

    from datalab_sdk import ConvertOptions, DatalabClient  # type: ignore

    with tempfile.TemporaryDirectory() as tmp_dir, ThreadPoolExecutor(1) as pool:
        tmp_path = Path(tmp_dir) / "upload.png"
        tmp_path.write_bytes(raw)
        result = pool.submit(
            DatalabClient(api_key=os.environ.get("DATALAB_API_KEY")).convert,
            file_path=str(tmp_path),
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


def _decode_qr(data: bytes, config: Config) -> list[str]:
    """Decode QR codes from the ORIGINAL colour image (thresholding destroys finder patterns)."""
    _check_image_pixels(data)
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
        detector = cv2.QRCodeDetector()
        ok, decoded, _points, _ = detector.detectAndDecodeMulti(img)
        results = [s for s in (decoded or []) if s] if ok else []
        if not results:
            val, _pts, _ = detector.detectAndDecode(img)
            if val:
                results = [val]
        if not results:
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            if gray.shape[0] * gray.shape[1] <= 4_000_000:
                up = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
                val, _pts, _ = detector.detectAndDecode(up)
                if val:
                    results = [val]
        return results
    except Exception as exc:  # noqa: BLE001 — best-effort
        log.debug("OpenCV QR decode failed: %s", exc)
        return []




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
    raw = await _read_upload_bounded(file, MAX_UPLOAD)
    cfg = settings_store.effective()
    try:
        artifact, result = await run_in_threadpool(analyze_bytes, raw, cfg, source_path=file.filename)
    except Exception as exc:  # noqa: BLE001
        log.exception("analysis failed")
        raise HTTPException(status_code=422, detail=f"could not analyze: {exc}") from exc
    return await run_in_threadpool(_respond, artifact, result)


@router.post("/scan/url")
async def scan_url(url: str = Form(...)) -> JSONResponse:
    url = (url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="empty url")
    cfg = settings_store.effective()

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
    raw = await _read_upload_bounded(file, MAX_UPLOAD)
    cfg = settings_store.effective()
    try:
        artifact = await run_in_threadpool(ingest_image, raw, SourceType.CHAT, cfg)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:  # no OCR engine installed — actionable, not a 500
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not OCR image: {exc}") from exc
    return await run_in_threadpool(lambda: _respond(artifact, analyze_artifact(artifact, cfg)))


@router.post("/cases/{session_id}/evidence")
async def add_evidence(session_id: str, file: Optional[UploadFile] = File(None),
                       text: Optional[str] = Form(None), url: Optional[str] = Form(None),
                       product: bool = Form(False)) -> JSONResponse:
    """Add ONE piece of evidence to a case: a file (screenshot / .eml / .txt), pasted text, or a URL.

    Each is normalised by its own intake path, analysed on its own, and stored with both the tagged
    text (for the extractor) and the full structured artifact. A URL is analysed statically — it is
    never visited. Works without the chat assistant.
    """
    given = [x for x in (file, (text or "").strip(), (url or "").strip()) if x]
    if len(given) != 1:
        raise HTTPException(status_code=400, detail="send exactly one of: file, text, url")
    cfg = settings_store.effective()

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
                from detectors.analyzers.web_live import page_text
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
                    except ValueError as exc:
                        raise HTTPException(status_code=400, detail=str(exc)) from exc
                    except RuntimeError as exc:  # no OCR engine installed
                        raise HTTPException(status_code=501, detail=str(exc)) from exc
                    kind = "image"
                    if product:
                        artifact.product_photo = True
                        sha = artifact.image_sha256 or ""
                        if cfg.assistant.allow_network:
                            vision_on = cfg.assistant.allow_vision
                            with ThreadPoolExecutor(max_workers=2) as pool:
                                f_web = pool.submit(reverse_image, raw, sha)
                                f_vis = pool.submit(inspect_product_image, raw, sha, cfg) if vision_on else None
                                try:
                                    status, detail, pages = f_web.result()
                                    artifact.image_web = {"status": status, "detail": detail, "pages": pages}
                                except Exception as exc:  # noqa: BLE001
                                    artifact.image_web = {"status": "tool_error", "detail": type(exc).__name__, "pages": []}
                                if f_vis is not None:
                                    try:
                                        artifact.product_vision = f_vis.result()
                                    except Exception as exc:  # noqa: BLE001
                                        artifact.product_vision = {"status": "tool_error", "detail": type(exc).__name__}
                                else:
                                    artifact.product_vision = {"status": "not_checked", "detail": "AI Vision đang tắt trong Cài đặt"}
                        else:
                            artifact.image_web = {"status": "not_checked", "detail": "tắt mạng", "pages": []}
                            artifact.product_vision = {"status": "not_checked", "detail": "tắt mạng"}
                    MEDIA_DIR.mkdir(parents=True, exist_ok=True)
                    ref = MEDIA_DIR / f"{artifact.artifact_id}.img"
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
            remember(artifact, result, session_id)
            store.add_attachment(
                session_id, artifact.artifact_id, ev_name, kind,
                sha256=artifact.image_sha256 or (hashlib.sha256(raw).hexdigest() if (kind == "audio" and raw is not None) else None),
                bytes_ref=bytes_ref,
                text=evidence_text(artifact),
                artifact_json=artifact.model_dump_json(exclude={"attachments": {"__all__": {"data"}}}),
                result_json=result.model_dump_json())
            record_evidence_intel(session_id, artifact.artifact_id, cfg)
            verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
            return JSONResponse({"artifact_id": artifact.artifact_id, "kind": kind, "verdict": verdict,
                                 "score": result.score})
        finally:
            store.close()

    return await run_in_threadpool(_process)
