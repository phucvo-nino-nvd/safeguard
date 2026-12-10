from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ա": "w", "ո": "n", "г": "r",
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
    "ι": "i", "κ": "k", "μ": "m", "χ": "x",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i", "|": "l",
}


def ascii_skeleton(text: str) -> str:
    if not text:
        return ""
    try:
        from confusable_homoglyphs import confusables  # type: ignore

        out = []
        for ch in unicodedata.normalize("NFKC", text.lower()):
            info = confusables.is_confusable(ch, greedy=False, preferred_aliases=["latin"])
            if info and info[0].get("homoglyphs"):
                out.append(info[0]["homoglyphs"][0]["c"].lower())
            else:
                out.append(_CONFUSABLES.get(ch, ch))
        return "".join(out)
    except Exception:
        pass

    normalized = unicodedata.normalize("NFKC", text.lower())
    return "".join(_CONFUSABLES.get(ch, ch) for ch in normalized)


def levenshtein(a: str, b: str) -> int:
    try:
        import Levenshtein  # type: ignore

        return int(Levenshtein.distance(a, b))
    except ImportError:
        pass
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def defang(url: str) -> str:
    if not url:
        return url
    return (
        url.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace("ftp://", "fxp://")
        .replace(".", "[.]")
        .replace("@", "[at]")
    )


@lru_cache(maxsize=32)
def fold_vi(text: str) -> tuple[str, str]:
    nfc = unicodedata.normalize("NFC", text or "")
    folded = "".join(
        "d" if c == "đ" else "D" if c == "Đ" else unicodedata.normalize("NFD", c)[0] for c in nfc
    )
    return folded, nfc


def norm_quote(text: str) -> str:
    return " ".join(fold_vi(text)[0].lower().split())


def compile_patterns(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


def match_phrases(text: str, patterns) -> list[str]:
    folded, nfc = fold_vi(text)
    seen: list[str] = []
    for rx in patterns:
        m = rx.search(folded)
        if m:
            phrase = " ".join(nfc[m.start():m.end()].split())
            if phrase.lower() not in {p.lower() for p in seen}:
                seen.append(phrase)
    return seen
