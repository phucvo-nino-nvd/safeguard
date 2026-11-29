"""Audio intake (Call-Shield): validate, transcribe via OpenRouter multimodal STT, and normalise to EmailArtifact."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from typing import Literal

import requests

from common.runtime import cache_get, cache_set, http_post
from core.config import Config
from intake.schema import ChatTurn, EmailArtifact, SourceType

MAX_AUDIO_BYTES = 15 * 1024 * 1024
AUDIO_EXTENSIONS = (".mp3", ".wav", ".m4a", ".ogg", ".webm")

_EXT_TO_FMT = {
    ".mp3": "mp3",
    ".wav": "wav",
    ".m4a": "m4a",
    ".ogg": "ogg",
    ".webm": "webm",
}
_CTYPE_TO_FMT = {
    "audio/mpeg": "mp3",
    "audio/mp3": "mp3",
    "audio/wav": "wav",
    "audio/x-wav": "wav",
    "audio/wave": "wav",
    "audio/mp4": "m4a",
    "audio/x-m4a": "m4a",
    "audio/m4a": "m4a",
    "audio/ogg": "ogg",
    "audio/webm": "webm",
}

_TAGGED_LINE_RE = re.compile(r"^\s*\[(left|right|center)\]\s*(.+)$", re.IGNORECASE)
_CALLER_LINE_RE = re.compile(
    r"^\s*(?:người gọi|người bán|nguoi goi|nguoi ban|caller|seller)\s*:\s*(.+)$",
    re.IGNORECASE,
)
_BUYER_LINE_RE = re.compile(
    r"^\s*(?:người mua|người nghe|nguoi mua|tôi|toi|khách|khach|buyer)\s*:\s*(.+)$",
    re.IGNORECASE,
)
_FENCE_OPEN_RE = re.compile(r"^\s*```[a-zA-Z0-9_-]*\s*\n?")
_FENCE_CLOSE_RE = re.compile(r"\n?\s*```\s*$")

_STT_PROMPT = (
    "Hãy bóc băng (transcribe) nguyên văn cuộc gọi điện thoại tiếng Việt trong file âm thanh này. "
    "Yêu cầu bắt buộc:\n"
    "- Ghi chính xác từng câu chữ, KHÔNG tóm tắt, KHÔNG tự sửa hay làm tròn số.\n"
    "- Giữ nguyên vẹn số tài khoản ngân hàng (STK), số điện thoại, giá bán, số tiền cọc, "
    "đường link, và các câu thúc ép/đe dọa/né tránh kiểm chứng nếu có.\n"
    "- Phân tách từng lượt nói trên một dòng riêng, mở đầu bằng [left] cho người gọi/người bán "
    "hoặc [right] cho người nghe/người mua khi phân biệt được (nếu chỉ có một giọng thì mặc định [left]).\n"
    "- Chỉ trả về các dòng hội thoại đã bóc băng, không thêm lời giải thích. "
    "Nếu âm thanh không có lời nói hoặc hoàn toàn không nghe rõ, chỉ trả về [NO_SPEECH]."
)


def _detect_audio_format(data: bytes, filename: str, content_type: str = "") -> str:
    """Detect supported audio container format from filename, MIME type, or magic bytes."""
    lname = (filename or "").strip().lower()
    for ext, fmt in _EXT_TO_FMT.items():
        if lname.endswith(ext):
            return fmt

    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype in _CTYPE_TO_FMT:
        return _CTYPE_TO_FMT[ctype]

    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data[:3] == b"ID3" or (len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0):
        return "mp3"
    if data[:4] == b"OggS":
        return "ogg"
    if len(data) >= 8 and data[4:8] == b"ftyp":
        return "m4a"
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return "webm"

    raise ValueError("Định dạng âm thanh không được hỗ trợ (hỗ trợ .mp3, .wav, .m4a, .ogg, .webm).")


def _parse_audio_turns(raw_text: str) -> tuple[str, list[ChatTurn]]:
    """Normalise STT transcript lines into merged ChatTurns and plain body text."""
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = _FENCE_OPEN_RE.sub("", cleaned, count=1)
        cleaned = _FENCE_CLOSE_RE.sub("", cleaned, count=1).strip()

    turns: list[ChatTurn] = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("```"):
            continue
        side: Literal["left", "right", "center"] = "left"
        text = line
        if m := _TAGGED_LINE_RE.match(line):
            matched_side = m.group(1).lower()
            side = matched_side if matched_side in ("left", "right", "center") else "left"  # type: ignore[assignment]
            text = m.group(2).strip()
        elif m := _CALLER_LINE_RE.match(line):
            side = "left"
            text = m.group(1).strip()
        elif m := _BUYER_LINE_RE.match(line):
            side = "right"
            text = m.group(1).strip()
        if not text:
            continue
        if turns and turns[-1].side == side:
            turns[-1].text = f"{turns[-1].text}\n{text}"
        else:
            turns.append(ChatTurn(side=side, text=text))

    plain_text = "\n".join(t.text for t in turns)
    return plain_text, turns


def transcribe_audio(data: bytes, filename: str, config: Config, *, content_type: str = "") -> str:
    """Transcribe a Vietnamese phone call audio file via OpenRouter multimodal input_audio."""
    if not data:
        raise ValueError("File âm thanh rỗng.")
    if len(data) > MAX_AUDIO_BYTES:
        raise ValueError("File âm thanh vượt quá giới hạn 15MB.")

    sha = hashlib.sha256(data).hexdigest()
    cached = cache_get(config, "audio_stt", sha)
    if isinstance(cached, str) and cached.strip():
        return cached

    fmt = _detect_audio_format(data, filename, content_type)
    if not config.assistant.allow_network:
        raise RuntimeError("Bóc băng ghi âm cần bật kết nối mạng (nút 🌐 Mạng trong Cài đặt).")

    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("Thiếu OPENROUTER_API_KEY để bóc băng ghi âm cuộc gọi.")

    payload = {
        "model": config.assistant.cloud_vision_model,
        "temperature": 0.0,
        "max_tokens": 1000,
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": _STT_PROMPT},
                    {
                        "type": "input_audio",
                        "input_audio": {
                            "data": base64.b64encode(data).decode("ascii"),
                            "format": fmt,
                        },
                    },
                ],
            }
        ],
    }

    try:
        resp = http_post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json=payload,
            timeout=(5.0, 45.0),
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Không thể kết nối dịch vụ bóc băng ghi âm ({type(exc).__name__}).") from exc

    if resp.status_code in (401, 403):
        raise RuntimeError("OPENROUTER_API_KEY không hợp lệ hoặc không có quyền bóc băng ghi âm.")
    if resp.status_code == 429:
        raise RuntimeError("Dịch vụ bóc băng ghi âm đang quá tải (429), vui lòng thử lại sau.")
    try:
        resp.raise_for_status()
    except requests.HTTPError as exc:
        raise RuntimeError(f"Lỗi dịch vụ bóc băng ghi âm (HTTP {resp.status_code}).") from exc

    try:
        body = resp.json()
        content = body["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("Phản hồi bóc băng ghi âm không hợp lệ.") from exc

    if isinstance(content, list):
        parts = [p.get("text", "") if isinstance(p, dict) else str(p) for p in content]
        text = "\n".join(part for part in parts if part)
    else:
        text = str(content or "")

    text = re.sub(r"\[NO_SPEECH\]", "", text, flags=re.IGNORECASE).strip()
    if not text:
        raise RuntimeError("Không nghe rõ nội dung lời nói trong file ghi âm.")
    cache_set(config, "audio_stt", sha, text, ttl_seconds=None)
    return text


def ingest_audio(data: bytes, filename: str, config: Config, *, content_type: str = "") -> EmailArtifact:
    """Transcribe an audio file and convert it into a universal EmailArtifact."""
    raw_text = transcribe_audio(data, filename, config, content_type=content_type)
    plain_text, turns = _parse_audio_turns(raw_text)
    if not turns:
        raise RuntimeError("Không nghe rõ nội dung lời nói trong file ghi âm.")

    from intake.main import _url_item, extract_addresses, extract_entities  # lazy import to avoid circular dependency

    tagged_text = "\n".join(f"[{t.side}] {line}" for t in turns for line in t.text.split("\n"))
    ent = extract_entities(plain_text)
    addrs = extract_addresses(tagged_text)

    return EmailArtifact(
        artifact_id=hashlib.sha256(data).hexdigest()[:16],
        source_path=filename,
        source_format="audio",
        source_type=SourceType.AUDIO,
        body_text=plain_text,
        urls=[_url_item(u, "audio") for u in ent["urls"]],
        phones=ent["phones"],
        addresses=addrs,
        handles=ent["handles"],
        emails=ent["emails"],
        turns=turns,
        raw_size=len(data),
        parse_warnings=["audio transcribed via OpenRouter multimodal STT"],
    )
