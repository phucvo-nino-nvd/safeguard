from __future__ import annotations

import base64
import os
from typing import Optional

from common.runtime import LOOKUP_USER_AGENT, cached_lookup, http_post


def reverse_image(data: bytes, sha256: str) -> tuple[str, Optional[str], list[str]]:
    key = os.environ.get("GOOGLE_VISION_API_KEY")
    if not key:
        return "not_checked", "thiếu GOOGLE_VISION_API_KEY", []

    def run():
        try:
            from common.runtime import prepare_vision_image
            img_bytes, _ = prepare_vision_image(data, max_dim=1280, quality=85)
        except ImportError:
            img_bytes = data
        body = {"requests": [{"image": {"content": base64.b64encode(img_bytes).decode()},
                              "features": [{"type": "WEB_DETECTION", "maxResults": 10}]}]}
        try:
            r = http_post("https://vision.googleapis.com/v1/images:annotate", json=body,
                          headers={"X-Goog-Api-Key": key, "User-Agent": LOOKUP_USER_AGENT}, timeout=(4.0, 20.0))
            if r.status_code == 403:
                return "tool_error", "key chưa được bật Cloud Vision API", []
            r.raise_for_status()
            res = r.json()["responses"][0]
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__, []
        if "error" in res:
            return "tool_error", res["error"].get("message", "lỗi Vision"), []
        web = res.get("webDetection", {})
        pages = [p["url"] for p in web.get("pagesWithMatchingImages", []) if p.get("url")]
        full = len(web.get("fullMatchingImages", []))
        if not pages and not full:
            return "no_match", None, []
        return "hit", f"{len(pages)} trang, {full} ảnh trùng hoàn toàn", pages[:5]

    return cached_lookup("reverse_image", sha256, run)
