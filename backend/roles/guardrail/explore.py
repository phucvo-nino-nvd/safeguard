from __future__ import annotations

from typing import Optional

from common.schema import Category, Finding, Severity
from phases.extractor.main import CATEGORY_VI, RISKY_CATEGORIES, based_on, explore_case


def _label(node: dict) -> str:
    review = node.get("review") or {}
    parts = [CATEGORY_VI.get(review.get("category", ""), "")] if review else []
    if review.get("complaints"):
        parts.append(f"{review['complaints']} bình luận tố cáo")
    reverse = node.get("reverse") or {}
    if reverse.get("status") == "hit":
        parts.append("ảnh đã có trên mạng")
    parts += node.get("signs", [])[:2]
    return "; ".join(p for p in parts if p) or node.get("detail") or ""


def exploration_checks(nodes: list[dict]) -> list:
    from common.schema import Check

    return [Check(target=n["value"], kind="link" if n["kind"] == "url" else "image", check="deep_probe",
                  status=n.get("status", "not_checked"), detail=_label(n) or None, url=n["value"],
                  evidence_ids=[n["root"]] if n.get("root") else [])
            for n in nodes]


def exploration_finding(nodes: list[dict]) -> Optional[Finding]:
    hits = [n for n in nodes if n.get("status") == "hit"]
    if not hits:
        return None
    severe = any((n.get("review") or {}).get("category") in RISKY_CATEGORIES
                 or (n.get("review") or {}).get("risk") == "high" for n in hits)
    return Finding(
        id="LINKED_CONTENT_RISK", analyzer="explore", category=Category.WEB,
        severity=Severity.HIGH if severe else Severity.MEDIUM,
        title=f"{len(hits)} trang hoặc ảnh liên kết có dấu hiệu rủi ro",
        description="Hệ thống đã lần theo các link và ảnh người bán đưa (và link, ảnh bên trong chúng). "
                    "Các mục sau có dấu hiệu đáng ngờ: "
                    + " | ".join(f"{n['value'][:80]}: {_label(n)}" for n in hits[:5]),
        evidence={"items": [{"value": n["value"], "depth": n["depth"], "label": _label(n)} for n in hits]},
        confidence=0.7,
        recommendation="Xem bước 'Điều tra sâu' trong workflow để biết từng trang và ảnh đã kiểm tra trước khi chuyển tiền.",
        tags=["explore", "linked-content"],
    )
