from __future__ import annotations

import re
from typing import Optional

from common.textutils import fold_vi
from common.schema import Fact, Finding, Severity, TransactionFacts
from phases.investigator.tools.risk_detection.findings import transaction_finding


_BRAND_GROUPS: dict[str, re.Pattern[str]] = {
    "apple_phone": re.compile(r"\biphone\b"),
    "apple_laptop": re.compile(r"\bmacbook\b"),
    "lenovo": re.compile(r"\bthinkpad\b"),
    "dell": re.compile(r"\b(?:dell|xps|latitude)\b"),
    "hp": re.compile(r"\b(?:elitebook|probook|pavilion)\b"),
    "asus": re.compile(r"\b(?:asus|zenbook|rog|vivobook)\b"),
    "samsung": re.compile(r"\b(?:samsung|galaxy)\b"),
    "canon": re.compile(r"\bcanon\b"),
    "sony": re.compile(r"\bsony\b"),
    "fujifilm": re.compile(r"\bfujifilm\b"),
}
_MINT_CLAIM = re.compile(
    r"(?:\b(?:moi|dep)\s*9[89](?:/99)?\s*%|\b(?:like\s*new|nhu\s*moi|"
    r"khong\s*tray|khong\s*xuoc|khong\s*mop|dep\s*keng|"
    r"khong\s*t[iy]\s*vet|nguyen\s*seal|man\s*dep\s*khong\s*am)\b)"
)
_DEFECT_DAMAGE = re.compile(
    r"\b(?:tray|xuoc|mop|nut|vo|be|troc\s+son|soc\s+man|am\s+man|"
    r"diem\s+chet|chay\s+muc|me|cong|scratch(?:ed|es)?|crack(?:ed|s)?|dent(?:ed|s)?|damaged|broken)\b"
)


def detect_visual_mismatch(
    facts: TransactionFacts,
    product_visions: Optional[list[dict]],
) -> list[Finding]:
    if not product_visions:
        return []
    ok_visions = [v for v in product_visions if isinstance(v, dict) and v.get("status") == "ok"]
    if not ok_visions:
        return []

    out: list[Finding] = []
    mint_facts = [
        f
        for f in ([facts.product] if facts.product else []) + list(facts.seller_claims)
        if f is not None and _MINT_CLAIM.search(fold_vi(f"{f.value} {f.quote}")[0].lower())
    ]
    if mint_facts:
        for v in ok_visions:
            defects = [str(d) for d in (v.get("visible_defects") or []) if d]
            bad_defects = [
                d for d in defects if _DEFECT_DAMAGE.search(fold_vi(d)[0].lower())
            ]
            if bad_defects:
                src = v.get("_source") or "product_photo"
                photo_fact = Fact(
                    value=", ".join(bad_defects),
                    source=src,
                    quote=str(v.get("condition_summary") or ", ".join(bad_defects)),
                )
                out.append(transaction_finding(
                    "IMAGE_VISUAL_MISMATCH",
                    Severity.MEDIUM,
                    "Mô tả ngoại trang không khớp với ảnh sản phẩm",
                    f"Người bán cam kết tình trạng '{mint_facts[0].quote}' nhưng ảnh chụp cho thấy dấu hiệu hư hại: {', '.join(bad_defects)}.",
                    [mint_facts[0], photo_fact],
                    confidence=0.65,
                    recommendation="Yêu cầu người bán giải thích vết hư hại trên ảnh và quay video cận cảnh trước khi giao dịch.",
                    visible_defects=bad_defects,
                ))
                break

    if facts.product:
        prod_text = fold_vi(f"{facts.product.value} {facts.product.quote}")[0].lower()
        claim_groups = {g for g, rx in _BRAND_GROUPS.items() if rx.search(prod_text)}
        if claim_groups:
            for v in ok_visions:
                detected = str(v.get("item_detected") or "").strip()
                if not detected:
                    continue
                det_text = fold_vi(detected)[0].lower()
                det_groups = {g for g, rx in _BRAND_GROUPS.items() if rx.search(det_text)}
                if det_groups and not (claim_groups & det_groups):
                    src = v.get("_source") or "product_photo"
                    photo_fact = Fact(value=detected, source=src, quote=detected)
                    out.append(transaction_finding(
                        "IMAGE_VISUAL_MISMATCH",
                        Severity.MEDIUM,
                        "Sản phẩm trong ảnh khác hãng/dòng máy người bán rao",
                        f"Tin rao ghi '{facts.product.value}' nhưng ảnh chụp được nhận diện là '{detected}'.",
                        [facts.product, photo_fact],
                        confidence=0.65,
                        recommendation="Kiểm tra lại ảnh đúng sản phẩm và yêu cầu ảnh chụp kèm thông số/serial máy thực tế.",
                        item_detected=detected,
                    ))
                    break

    return out
