"""OpenRouter multimodal VLM inspector strictly for seller product photos."""

from __future__ import annotations

import base64
import os
import re
import time

import requests
from pydantic import BaseModel, Field

from core.config import Config

_TTL = 3600.0
_cache: dict[str, tuple[float, dict]] = {}

_PROMPT = (
    "Bạn là chuyên gia kiểm định hàng hóa bảo vệ người mua đồ cũ tại Việt Nam. "
    "Hãy quan sát ảnh sản phẩm này và trả về DUY NHẤT một đối tượng JSON hợp lệ (không thêm chữ ngoài JSON) "
    "với đúng 6 trường bằng tiếng Việt ngắn gọn:\n"
    "- item_detected: tên/loại sản phẩm nhìn thấy trong ảnh (vd: 'iPhone 13 Pro màu xanh').\n"
    "- visible_defects: danh sách các vết trầy xước, cấn móp, nứt vỡ, ố màn, bong tróc nhìn thấy rõ (rỗng [] nếu không thấy).\n"
    "- angles_covered: các góc/chi tiết đã chụp trong ảnh (vd: 'mặt lưng', 'cụm camera').\n"
    "- missing_angles: các góc/chi tiết quan trọng còn thiếu cần xin người bán chụp thêm để kiểm tra.\n"
    "- authenticity_flags: CHỈ điền nếu ảnh rõ ràng là ảnh mạng/studio nền trắng, có watermark shop khác, "
    "hoặc ảnh chụp lại từ màn hình thiết bị khác; nếu là ảnh chụp thực tế bình thường thì để [].\n"
    "- condition_summary: tóm tắt ngắn tình trạng ngoại trang quan sát được."
)


class ProductVisionReport(BaseModel):
    """Structured VLM inspection report for one uploaded product photo."""

    item_detected: str = ""
    visible_defects: list[str] = Field(default_factory=list)
    angles_covered: list[str] = Field(default_factory=list)
    missing_angles: list[str] = Field(default_factory=list)
    authenticity_flags: list[str] = Field(default_factory=list)
    condition_summary: str = ""


def _detect_mime(data: bytes) -> str:
    """Detect PNG, JPEG, WEBP, or GIF MIME type from magic bytes."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return "image/jpeg"


def _prepare_image_bytes(data: bytes) -> tuple[bytes, str]:
    """Downscale oversized images (>1.5 MB) to max 1280px JPEG on a best-effort basis."""
    mime = _detect_mime(data)
    if len(data) <= 1_500_000:
        return data, mime
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = np.frombuffer(data, np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is not None:
            h, w = img.shape[:2]
            max_side = max(h, w)
            if max_side > 1280:
                scale = 1280.0 / max_side
                img = cv2.resize(
                    img,
                    (max(1, int(w * scale)), max(1, int(h * scale))),
                    interpolation=cv2.INTER_AREA,
                )
            ok, enc = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 85])
            if ok:
                return bytes(enc), "image/jpeg"
    except Exception:  # noqa: BLE001
        pass
    return data, mime


def _parse_json_reply(content: str) -> ProductVisionReport:
    """Extract JSON object from VLM reply (tolerating markdown fences) and validate."""
    text = (content or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError("no JSON object found in vision reply")
    return ProductVisionReport.model_validate_json(text[start : end + 1])


def inspect_product_image(data: bytes, sha256: str, config: Config) -> dict:
    """Inspect a product photo via OpenRouter multimodal VLM with sha256 TTL caching."""
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        return {"status": "not_checked", "detail": "thiếu OPENROUTER_API_KEY"}

    if sha256:
        hit = _cache.get(sha256)
        if hit and time.monotonic() - hit[0] < _TTL:
            return hit[1]

    img_bytes, mime = _prepare_image_bytes(data)
    data_url = f"data:{mime};base64,{base64.b64encode(img_bytes).decode('ascii')}"
    model = config.assistant.cloud_vision_model
    payload = {
        "model": model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": _PROMPT},
                    {"type": "image_url", "image_url": {"url": data_url}},
                ],
            }
        ],
    }

    try:
        r = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=(5.0, 25.0),
        )
        if r.status_code in (401, 403):
            return {
                "status": "tool_error",
                "detail": f"OpenRouter từ chối API key (HTTP {r.status_code})",
            }
        if r.status_code == 429:
            return {
                "status": "tool_error",
                "detail": "OpenRouter giới hạn tần suất (HTTP 429)",
            }
        r.raise_for_status()
        raw_content = r.json()["choices"][0]["message"]["content"]
        if isinstance(raw_content, list):
            raw_content = "".join(
                part.get("text", "") for part in raw_content if isinstance(part, dict)
            )
        report = _parse_json_reply(str(raw_content))
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "tool_error",
            "detail": f"{type(exc).__name__}: {exc}"[:160],
        }

    result = {"status": "ok", "model": model, **report.model_dump()}
    if sha256:
        _cache[sha256] = (time.monotonic(), result)
    return result
