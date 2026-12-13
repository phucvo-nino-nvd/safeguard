from __future__ import annotations

import re
from typing import Any

EMAIL = re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63})+\b")
URL = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|vn|net|org|info|xyz|top|online|site|shop|store|club|co|io|me|ly|link|click|vip|app|cc)"
    r"(?:/[^\s<>\"']*)?"
)
HOTLINE = re.compile(r"(?<![\d+])(?:1800|1900)[\s.-]?\d{3,4}(?:[\s.-]?\d{2,4})?\b")
OTP = re.compile(r"(?i)(\b(?:otp|mã|ma|code|passcode|pin)\b\D{0,25}?)(\d{4,8})\b")
CARD = re.compile(r"\b\d{4}(?:[\s-]\d{4}){3}(?:[\s-]?\d{1,3})?\b")
PHONE = re.compile(r"(?<![\w+])(?:\+84|84|0)[\s.-]?[35789]\d(?:[\s.-]?\d){7}\b")
NUMBER = re.compile(r"\b\d{8,19}\b")
LONG_DIGITS = re.compile(r"\d{7,}")
TOKEN = re.compile(r"\[[A-Z]+_\d+\]")

NOTE = (
    "\nValues like [PHONE_1], [NUMBER_1], [OTP_1] are personal data masked before leaving the "
    "user's device. Copy them exactly as written when quoting; never guess or reconstruct them."
)


class Masker:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self._tokens: dict[tuple[str, str], str] = {}
        self._counts: dict[str, int] = {}

    def token(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._tokens:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            tok = f"[{kind}_{self._counts[kind]}]"
            self._tokens[key], self.values[tok] = tok, value
        return self._tokens[key]

    def _sub(self, pattern: re.Pattern[str], kind: str, text: str) -> str:
        return pattern.sub(lambda m: self.token(kind, m.group(0)), text)

    def _url(self, url: str, emails: list[str]) -> str:
        base, sep, query = url.partition("?")
        base = self._sub(LONG_DIGITS, "NUMBER", base)
        if not sep:
            return base
        pairs = [p.partition("=") for p in query.split("&")]
        raw = lambda v: re.sub(r"\x01(\d+)\x01", lambda m: emails[int(m.group(1))], v)
        return base + "?" + "&".join(f"{k}={self.token('QUERY', raw(v))}" if eq and v else k + eq for k, eq, v in pairs)

    def mask(self, text: str) -> str:
        if not text:
            return text
        kept: list[str] = []
        emails: list[str] = []

        def keep(value: str) -> str:
            kept.append(value)
            return f"\x00{len(kept) - 1}\x00"

        def email(value: str) -> str:
            emails.append(value)
            return f"\x01{len(emails) - 1}\x01"

        work = EMAIL.sub(lambda m: email(m.group(0)), text.replace("\x01", ""))
        work = URL.sub(lambda m: keep(self._url(m.group(0), emails)), work)
        work = HOTLINE.sub(lambda m: keep(m.group(0)), work)
        work = OTP.sub(lambda m: m.group(1) + self.token("OTP", m.group(2)), work)
        work = self._sub(CARD, "CARD", work)
        work = self._sub(PHONE, "PHONE", work)
        work = self._sub(NUMBER, "NUMBER", work)
        work = re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], work)
        return re.sub(r"\x01(\d+)\x01", lambda m: self.token("EMAIL", emails[int(m.group(1))]), work)

    def unmask(self, text: str) -> str:
        return TOKEN.sub(lambda m: self.values.get(m.group(0), m.group(0)), text) if text else text

    def mask_any(self, data: Any) -> Any:
        return _walk(data, self.mask)

    def unmask_any(self, data: Any) -> Any:
        return _walk(data, self.unmask)

    def mask_messages(self, messages: list[dict]) -> list[dict]:
        out = [{**m, "content": self.mask_any(m.get("content")),
                **({"tool_calls": self.mask_any(m["tool_calls"])} if m.get("tool_calls") else {})}
               for m in messages]
        if self.values and out and out[0].get("role") == "system" and isinstance(out[0]["content"], str):
            out[0]["content"] += NOTE
        return out


def _walk(data: Any, fn) -> Any:
    if isinstance(data, str):
        return fn(data)
    if isinstance(data, dict):
        return {k: _walk(v, fn) for k, v in data.items()}
    if isinstance(data, list):
        return [_walk(v, fn) for v in data]
    return data
