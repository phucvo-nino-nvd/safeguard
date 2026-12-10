from __future__ import annotations

import re
from typing import Optional

from common.schema import OcrToken

_HANDLE_RE = re.compile(r"@[A-Za-z0-9_.]{2,30}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?(?:\d[\s.\-]?){6,12}\d(?!\d)")
_TIME_ONLY_RE = re.compile(r"^\s*(?:[01]?\d|2[0-3]):[0-5]\d\s*$")


def _center_y(t: OcrToken) -> float:
    return t.bbox[1] + t.bbox[3] / 2.0


def group_lines(tokens: list[OcrToken]) -> list[list[OcrToken]]:
    toks = [t for t in tokens if t.text and t.text.strip()]
    if not toks:
        return []
    heights = sorted(t.bbox[3] for t in toks)
    median_h = heights[len(heights) // 2] or 10
    band = max(6.0, median_h * 0.6)

    toks.sort(key=_center_y)
    lines: list[list[OcrToken]] = [[toks[0]]]
    line_cy = _center_y(toks[0])
    for t in toks[1:]:
        if abs(_center_y(t) - line_cy) <= band:
            lines[-1].append(t)
        else:
            lines.append([t])
        line_cy = sum(_center_y(x) for x in lines[-1]) / len(lines[-1])
    for line in lines:
        line.sort(key=lambda t: t.bbox[0])
    return lines


def reading_order(tokens: list[OcrToken]) -> str:
    lines = group_lines(tokens)
    return "\n".join(
        " ".join(t.text.strip() for t in line if t.text.strip()) for line in lines
    ).strip()


def sender_hint(tokens: list[OcrToken], image_height: Optional[int]) -> Optional[str]:
    if not tokens or not image_height:
        return None
    top = [t for t in tokens if _center_y(t) < image_height * 0.18 and t.text and t.text.strip()]
    if not top:
        return None
    lines = [" ".join(t.text.strip() for t in line) for line in group_lines(top)]
    for text in lines:
        m = _HANDLE_RE.search(text)
        if m:
            return m.group(0)
    for text in lines:
        m = _PHONE_RE.search(text)
        if m:
            return m.group(0).strip()
    for text in lines:
        if text.strip() and not _TIME_ONLY_RE.match(text.strip()):
            return text.strip()
    return None


def chat_turns(tokens: list[OcrToken], image_width: Optional[int]) -> list[tuple[str, str]]:
    if not tokens or not image_width:
        return []
    margin = 0.08 * image_width
    turns: list[tuple[str, str]] = []
    for line in group_lines(tokens):
        x0 = min(t.bbox[0] for t in line)
        x1 = max(t.bbox[0] + t.bbox[2] for t in line)
        left_gap, right_gap = x0, image_width - x1
        side = ("left" if right_gap - left_gap > margin
                else "right" if left_gap - right_gap > margin else "center")
        text = " ".join(t.text.strip() for t in line if t.text.strip())
        if turns and turns[-1][0] == side:
            turns[-1] = (side, f"{turns[-1][1]}\n{text}")
        else:
            turns.append((side, text))
    return turns
