"""Deterministic market-price valuation via hybrid web search + VND extraction."""

from __future__ import annotations

import re
import statistics
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from assessor.schema import Check
from core.config import Config
from core.textutils import defang, fold_vi
from detectors.schema import Category, Finding, Severity
from extractor.schema import TransactionFacts
from intake.vietqr import format_vnd
from investigator.websearch import web_search

_FLUFF_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:c[aầ]n\s+b[aá]n|c[aầ]n\s+pass|b[aá]n\s+g[aấ]p|b[aá]n\s+nhanh|b[aá]n|"
    r"thanh\s+l[yý]|pass(?:\s+l[aạ]i)?|gi[aá]\s+r[eẻ]|m[aá]y\s+zin|zin\s+all|"
    r"nguy[eê]n\s+zin|like\s*new|full\s*box|c[oò]n\s+b[aả]o\s+h[aà]nh|[đd][eẹ]p\s+keng)\b"
    r"|(?:\b[đd][eẹ]p\s*)?\b(?:9[0-9]|100)\s*%"
    r")"
)
_PRICE_TOKEN_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:gi[aá]\s*)?\d+(?:[.,]\d+)?\s*(?:tri[eệ]u|tr|c[uủ]|ng[aà]n|ngh[iì]n|k)(?:\d{1,3})?\b"
    r"|\b(?:gi[aá]\s*)?\d{1,3}(?:[.,]\d{3}){1,3}(?:\s*(?:vn[dđ]|[dđ]))?"
    r"|\b(?:gi[aá]\s*)?\d{4,}\s*(?:vn[dđ]|[dđ])\b"
    r")"
)

_MILLION_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:trieu|tr|cu)(?![a-z])(\d{1,3})?(?!\d)")
_THOUSAND_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:nghin|ngan|k)(?![a-z])")
_SEP_VND_RE = re.compile(r"(?<![\d.,])(\d{1,3}(?:[.,]\d{3}){2,3})(?:\s*(?:vnd|d)\b)?")
_PLAIN_VND_RE = re.compile(r"(?<![\d.,])(\d{4,})\s*(?:vnd|d)\b")

_SKIP_PREFIX_RE = re.compile(
    r"\b(?:tra\s+gop|dua\s+truoc|tra\s+truoc|gop|moi\s+thang|tien\s+coc|dat\s+coc|coc)\s*$"
)
_RESOLUTION_PREFIX_RE = re.compile(r"\b(?:do\s+phan\s+giai|resolution|man\s+hinh|video|camera|quay)\s*$")
_RESOLUTION_TOKEN_RE = re.compile(r"^(?:2|4|8)k$")

_ACCESSORY_TITLE = re.compile(
    r"\b(?:thay\s+(?:pin|man\s+hinh|vo|ban\s+phim|kinh|camera)|sua\s+chua|ep\s+kinh|"
    r"op\s+lung|cuong\s+luc|dan\s+man|bao\s+da|cap\s+sac|cu\s+sac|sac\s+zin|"
    r"linh\s+kien|phu\s+kien|tra\s+gop|thu\s+cu\s+doi\s+moi|gia\s+thu\s+mua|ban\s+phim\s+roi)\b"
)


def _clean_product_name(name: str) -> str:
    """Strip listing fluff and embedded price tokens, normalize spaces, and cap at 60 chars."""
    s = _PRICE_TOKEN_RE.sub(" ", name or "")
    s = _FLUFF_RE.sub(" ", s)
    s = re.sub(r"[\s,|:/\-]+$", "", re.sub(r"^[\s,|:/\-]+", "", s))
    return " ".join(s.split())[:60].strip()


def build_queries(product: str, deal_type: str) -> list[str]:
    """Build market-price web search queries tailored to the product and deal type."""
    clean = _clean_product_name(product) or (product or "").strip()
    if deal_type == "lodging":
        return [f"giá phòng {clean} 1 đêm", f"đặt phòng {clean} giá bao nhiêu"]
    return [f"{clean} cũ giá bao nhiêu", f"mua bán {clean} cũ"]


def extract_vnd_amounts(text: str) -> list[int]:
    """Extract plausible non-overlapping VND price integers (100k..500M) from text."""
    folded_raw, nfc = fold_vi(text or "")
    folded = folded_raw.lower()
    used_spans: list[tuple[int, int]] = []
    found: list[tuple[int, int]] = []

    patterns = (
        ("million", _MILLION_RE),
        ("thousand", _THOUSAND_RE),
        ("sep", _SEP_VND_RE),
        ("plain", _PLAIN_VND_RE),
    )

    for kind, rx in patterns:
        for m in rx.finditer(folded):
            s, e = m.start(), m.end()
            if any(not (e <= us or s >= ue) for us, ue in used_spans):
                continue
            if kind == "million" and "cũ" in nfc[s:e].lower():
                continue
            used_spans.append((s, e))

            prefix = folded[max(0, s - 28) : s]
            if _SKIP_PREFIX_RE.search(prefix) or _RESOLUTION_PREFIX_RE.search(prefix):
                continue

            if kind == "million":
                num_str, tail = m.group(1), m.group(2)
                val = round(float(num_str.replace(",", ".")) * 1_000_000)
                if tail:
                    val += int(tail) * (10 ** (6 - len(tail)))
            elif kind == "thousand":
                if _RESOLUTION_TOKEN_RE.match(m.group(0).strip()):
                    continue
                val = round(float(m.group(1).replace(",", ".")) * 1_000)
            elif kind == "sep":
                raw_digits = m.group(1)
                if raw_digits.startswith("0"):
                    continue
                if not m.group(0).endswith(("vnd", "d")) and e < len(folded) and folded[e].isdigit():
                    continue
                val = int(re.sub(r"[.,]", "", raw_digits))
            else:
                raw_digits = m.group(1)
                if raw_digits.startswith("0"):
                    continue
                val = int(raw_digits)

            if 100_000 <= val <= 500_000_000:
                found.append((s, val))

    found.sort(key=lambda item: item[0])
    return [val for _, val in found]


def extract_price_samples(
    results: list[dict],
    *,
    asking_price_vnd: int,
    deal_type: str = "other",
) -> list[dict]:
    """Deduplicate search hits, drop accessory/outlier prices, and emit one median sample per URL."""
    seen: set[str] = set()
    samples: list[dict] = []
    upper = max(500_000_000, asking_price_vnd * 10)

    for r in results:
        title = (r.get("title") or "").strip()
        url = (r.get("url") or "").strip()
        dedupe_key = url or title
        if not dedupe_key or dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        if _ACCESSORY_TITLE.search(fold_vi(title)[0].lower()):
            continue

        amounts = extract_vnd_amounts(f"{title} {r.get('snippet', '')}")
        valid = [
            a
            for a in amounts
            if not (deal_type != "lodging" and asking_price_vnd > 2_000_000 and a < 500_000)
            and a <= upper
        ]
        if valid:
            samples.append(
                {
                    "price_vnd": int(statistics.median(valid)),
                    "title": title,
                    "url": url,
                }
            )
    return samples


def check_market_price(
    facts: Optional[TransactionFacts],
    config: Config,
) -> tuple[list[Finding], list[Check]]:
    """Compare seller asking price against deterministic web search market samples."""
    if (
        facts is None
        or facts.product is None
        or not facts.asking_price_vnd
        or facts.asking_price_vnd <= 0
    ):
        return [], []

    target = facts.product.value
    eids = list(
        dict.fromkeys(
            f.source for f in (facts.product, facts.asking_price) if f and f.source
        )
    )

    if not (config.assistant.allow_network and config.assistant.allow_web_search):
        return (
            [],
            [
                Check(
                    target=target,
                    kind="product",
                    check="market_price",
                    status="not_checked",
                    detail="tắt mạng hoặc tìm web đang tắt",
                    evidence_ids=eids,
                )
            ],
        )

    queries = build_queries(target, facts.deal_type)
    all_results: list[dict] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(web_search, q, config) for q in queries]
        for fut in futs:
            try:
                res = fut.result(timeout=8.0)
                if isinstance(res, list):
                    all_results.extend(res)
            except Exception:  # noqa: BLE001
                pass

    samples = extract_price_samples(
        all_results,
        asking_price_vnd=facts.asking_price_vnd,
        deal_type=facts.deal_type,
    )
    if len(samples) < 2:
        return (
            [],
            [
                Check(
                    target=target,
                    kind="product",
                    check="market_price",
                    status="miss",
                    detail="chưa đủ dữ liệu giá tham chiếu",
                    evidence_ids=eids,
                )
            ],
        )

    prices = sorted(s["price_vnd"] for s in samples)
    p_min = prices[0]
    p_max = prices[-1]
    p_med = int(statistics.median(prices))
    asking = facts.asking_price_vnd
    diff_pct = (asking - p_med) / p_med

    cite = [
        {"value": f.value, "source": f.source, "quote": f.quote}
        for f in (facts.product, facts.asking_price)
        if f
    ]
    ev_base = {
        "facts": cite,
        "asking_price_vnd": asking,
        "min_vnd": p_min,
        "median_vnd": p_med,
        "max_vnd": p_max,
        "diff_pct": round(diff_pct, 3),
        "sample_count": len(samples),
        "sources": [
            {
                "title": s["title"],
                "url": defang(s["url"]),
                "price_vnd": s["price_vnd"],
            }
            for s in samples[:5]
        ],
    }
    top_url = samples[0]["url"] or None

    if diff_pct <= -0.40:
        finding = Finding(
            id="TXN_PRICE_TOO_LOW",
            analyzer="market_price",
            category=Category.SCAM,
            severity=Severity.HIGH,
            title=f"Giá rao rẻ bất thường (thấp hơn ~{abs(diff_pct):.0%} giá thị trường)",
            description=(
                f"Giá người bán đưa ra là {format_vnd(asking)}, thấp hơn rất nhiều so với mặt bằng "
                f"tham chiếu {format_vnd(p_min)}–{format_vnd(p_max)} (trung vị {format_vnd(p_med)}, {len(samples)} nguồn)."
            ),
            evidence=ev_base,
            confidence=0.8,
            recommendation="Cảnh giác bẫy giá rẻ câu cọc; tuyệt đối không chuyển tiền trước khi kiểm tra hàng thật tận tay.",
            tags=["transaction", "market_price"],
        )
        check = Check(
            target=target,
            kind="product",
            check="market_price",
            status="hit",
            detail=(
                f"Giá rao {format_vnd(asking)} thấp hơn ~{abs(diff_pct):.0%} "
                f"so với trung vị {format_vnd(p_med)} ({format_vnd(p_min)}–{format_vnd(p_max)}, {len(samples)} nguồn)"
            ),
            url=top_url,
            evidence_ids=eids,
        )
        return [finding], [check]

    if diff_pct <= -0.25:
        finding = Finding(
            id="TXN_PRICE_BELOW_MARKET",
            analyzer="market_price",
            category=Category.SCAM,
            severity=Severity.MEDIUM,
            title=f"Giá rao thấp hơn mặt bằng thị trường (~{abs(diff_pct):.0%})",
            description=(
                f"Giá người bán đưa ra là {format_vnd(asking)}, thấp hơn mặt bằng "
                f"tham chiếu {format_vnd(p_min)}–{format_vnd(p_max)} (trung vị {format_vnd(p_med)}, {len(samples)} nguồn)."
            ),
            evidence=ev_base,
            confidence=0.65,
            recommendation="Kiểm tra kỹ ngoại trang, số serial và đối chiếu lý do bán rẻ trước khi trả tiền.",
            tags=["transaction", "market_price"],
        )
        check = Check(
            target=target,
            kind="product",
            check="market_price",
            status="hit",
            detail=(
                f"Giá rao {format_vnd(asking)} thấp hơn ~{abs(diff_pct):.0%} "
                f"so với trung vị {format_vnd(p_med)} ({format_vnd(p_min)}–{format_vnd(p_max)}, {len(samples)} nguồn)"
            ),
            url=top_url,
            evidence_ids=eids,
        )
        return [finding], [check]

    deal_lo = int(max(p_min, round(p_med * 0.88, -4)))
    deal_hi = int(min(p_max, round(p_med * 0.96, -4)))
    if deal_lo > deal_hi:
        deal_lo, deal_hi = p_min, p_med

    check = Check(
        target=target,
        kind="product",
        check="market_price",
        status="ok",
        detail=(
            f"Giá tham chiếu {format_vnd(p_min)}–{format_vnd(p_max)} "
            f"(trung vị {format_vnd(p_med)}, {len(samples)} nguồn) · "
            f"Gợi ý deal: {format_vnd(deal_lo)}–{format_vnd(deal_hi)}"
        ),
        url=top_url,
        evidence_ids=eids,
    )
    return [], [check]
