"""OpenRouter multimodal VLM inspector strictly for seller product photos."""

from __future__ import annotations

import base64
import os
import re

import requests
from pydantic import BaseModel, Field

from common.runtime import TTLCache, http_post, prepare_vision_image
from core.config import Config

_cache = TTLCache(max_size=256, ttl_seconds=3600.0)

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


def _prepare_image_bytes(data: bytes) -> tuple[bytes, str]:
    """Downscale oversized images to max 1280px JPEG on a best-effort basis."""
    return prepare_vision_image(data, max_dim=1280, quality=85)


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
    if not (config.assistant.allow_network and config.assistant.allow_vision):
        return {"status": "not_checked", "detail": "AI Vision đang tắt trong Cài đặt"}

    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        return {"status": "not_checked", "detail": "thiếu OPENROUTER_API_KEY"}

    if sha256:
        hit = _cache.get(sha256)
        if hit is not None:
            return hit

    img_bytes, mime = _prepare_image_bytes(data)
    data_url = f"data:{mime};base64,{base64.b64encode(img_bytes).decode('ascii')}"
    model = config.assistant.cloud_vision_model
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 1000,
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
        r = http_post(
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
        _cache.set(sha256, result)
    return result
