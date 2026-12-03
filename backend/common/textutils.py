"""Text/URL indicators shared across analyzers: homoglyph skeletons, edit distance, defang.

``ascii_skeleton`` maps confusable characters (Cyrillic/Greek lookalikes, fullwidth forms,
and common leet substitutions) down to a canonical ASCII form. Two strings that render
alike collapse to the same skeleton, which is how ``paypа1.com`` (Cyrillic 'а' + digit '1')
gets caught next to ``paypal.com``. ``confusable_homoglyphs`` is used when installed.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

# Confusable -> ASCII. Kept deliberately focused on brand-spoofing lookalikes.
_CONFUSABLES = {
    # Cyrillic homoglyphs
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ա": "w", "ո": "n", "г": "r",
    # Greek homoglyphs
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
    "ι": "i", "κ": "k", "μ": "m", "χ": "x",
    # Common leet substitutions used in typosquats
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i", "|": "l",
}


def ascii_skeleton(text: str) -> str:
    """Collapse a string to a canonical ASCII skeleton for lookalike comparison."""
    if not text:
        return ""
    try:  # prefer the library's curated confusable table when available
        from confusable_homoglyphs import confusables  # type: ignore

        # Normalise each char to its most common ASCII confusable if one exists.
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
    """Edit distance. Uses python-Levenshtein when installed, else a pure-python DP."""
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
    """Render a URL non-clickable for safe display in reports/logs."""
    if not url:
        return url
    return (
        url.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace("ftp://", "fxp://")
        .replace(".", "[.]")
        .replace("@", "[at]")
    )


@lru_cache(maxsize=32)  # analyzers run dozens of patterns over the same text
def fold_vi(text: str) -> tuple[str, str]:
    """Strip Vietnamese diacritics -> ``(folded, nfc)`` with ``len(folded) == len(nfc)``.

    Lexicons are written unaccented so "chuyển khoản" and the evasive "chuyen khoan" both match;
    because folding is 1 char -> 1 char, a match span on ``folded`` slices the accented original
    out of ``nfc`` for evidence. Note: folding merges tones (gấp/gặp -> gap), so lexicon phrases
    must stay unambiguous without them.
    """
    nfc = unicodedata.normalize("NFC", text or "")
    folded = "".join(
        "d" if c == "đ" else "D" if c == "Đ" else unicodedata.normalize("NFD", c)[0] for c in nfc
    )
    return folded, nfc


def match_phrases(text: str, patterns) -> list[str]:
    """Distinct phrases (accented, as written) matched by ``patterns`` on the folded text."""
    folded, nfc = fold_vi(text)
    seen: list[str] = []
    for rx in patterns:
        m = rx.search(folded)
        if m:
            phrase = " ".join(nfc[m.start():m.end()].split())
            if phrase.lower() not in {p.lower() for p in seen}:
                seen.append(phrase)
    return seen


_FENCE_TAG = re.compile(r"</?\s*evidence", re.I)


def norm_quote(s: str) -> str:
    return " ".join(fold_vi(s)[0].lower().split())


def is_grounded(fact, evidence: dict[str, str]) -> bool:
    text = evidence.get(fact.source)
    return bool(text and fact.quote.strip() and norm_quote(fact.quote) in norm_quote(text))


def fence_evidence(evidence: dict[str, str]) -> str:
    return "\n\n".join(
        f'<evidence id="{eid}">\n{_FENCE_TAG.sub("[evidence", text or "")}\n</evidence>'
        for eid, text in evidence.items()
    )
