from __future__ import annotations

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

from common.runtime import cache_get, cache_set
from core.config import Config
from core.logging import get_logger
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact, SourceType

log = get_logger("explore")

PROBE_VERSION = 3
MAX_DEPTH = 2
MAX_PROBES = 20
MAX_REVIEW_CHARS = 40_000
RISKY_CATEGORIES = {"gambling", "phishing_login", "investment_scam", "adult"}
CATEGORY_VI = {
    "shop": "trang bán hàng", "marketplace_listing": "tin rao trên sàn", "social_post": "bài mạng xã hội",
    "gambling": "trang cờ bạc", "ads": "trang quảng cáo", "phishing_login": "trang đăng nhập giả",
    "investment_scam": "mời đầu tư", "adult": "nội dung người lớn", "news": "trang tin tức", "other": "trang khác",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_REVIEW_SCHEMA = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "enum": list(CATEGORY_VI)},
        "summary": {"type": "string"},
        "red_flags": {"type": "array", "items": {"type": "string"}},
        "complaints": {"type": "integer"},
        "one_star": {"type": "array", "items": {"type": "string"}},
        "risk": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["category", "summary", "red_flags", "complaints", "one_star", "risk"],
}
_REVIEW_PROMPT = (
    "Bạn là chuyên viên chống lừa đảo mua bán online ở Việt Nam. Đọc TOÀN BỘ nội dung trang dưới đây. "
    "Nếu có đánh giá hoặc bình luận, đọc các đánh giá 1 sao và bình luận tiêu cực trước, rồi đọc hết phần còn lại. "
    "Trả về JSON: category (loại trang), summary (1-2 câu tiếng Việt: trang này là gì, bán gì, của ai), "
    "red_flags (các điểm đáng ngờ, tiếng Việt, trích ngắn), complaints (số bình luận tố lừa đảo, không nhận hàng, hàng giả), "
    "one_star (tối đa 5 câu trích từ đánh giá 1 sao hoặc bình luận tố cáo), risk (low/medium/high). "
    "Chỉ dựa vào nội dung trang, không suy đoán."
)


_SPACE_RUN = re.compile(r"[ \t\u00a0]{3,}")


def _garbled(text: str) -> bool:
    words = re.findall(r"\w+", text.lower())
    if not words or _SPACE_RUN.search(text):
        return True
    repeats = sum(a == b for a, b in zip(words, words[1:]))
    stray = sum(len(w) == 1 and not w.isdigit() for w in words)
    return repeats >= 2 or (stray >= 3 and stray * 6 > len(words))


def _review(url: str, text: str, config: Config) -> Optional[dict]:
    from investigator.client import make_client

    use_cfg = config
    if config.assistant.backend in ("openrouter", "openai") and config.assistant.extract_model:
        use_cfg = config.model_copy(
            update={"assistant": config.assistant.model_copy(update={"model": config.assistant.extract_model})}
        )
    client = make_client(use_cfg)
    if hasattr(client, "available") and not client.available():
        return None
    res = client.chat(
        [{"role": "system", "content": _REVIEW_PROMPT},
         {"role": "user", "content": f"URL: {url}\n\n{text[:MAX_REVIEW_CHARS]}"}],
        json_schema=_REVIEW_SCHEMA, max_tokens=900,
    )
    if res.error or not res.content:
        return None
    try:
        data = json.loads(res.content[res.content.find("{"): res.content.rfind("}") + 1])
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("category") not in CATEGORY_VI:
        return None
    summary = data.get("summary")
    data["summary"] = summary if isinstance(summary, str) and not _garbled(summary) else ""
    data["red_flags"] = [x for x in data.get("red_flags") or [] if isinstance(x, str) and not _garbled(x)]
    return data


def _signs(res) -> list[str]:
    worst = sorted((f for f in res.findings if f.severity != "info"),
                   key=lambda f: -_SEVERITY_RANK.get(str(f.severity), 0))
    return [f.title for f in worst[:4]]


def _status(score: float, review: Optional[dict], config: Config, extra_hit: bool = False) -> str:
    risky = bool(review) and (review.get("risk") == "high" or review.get("category") in RISKY_CATEGORIES
                              or int(review.get("complaints") or 0) >= 3)
    return "hit" if extra_hit or risky or score >= config.scoring.suspicious_threshold else "ok"


def _probe_url(url: str, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    from assessor.main import analyze_artifact
    from detectors.analyzers.web_live import read_page
    from intake.main import ingest_text

    page = read_page(url, config)
    if not page:
        return {"status": "not_checked", "detail": "không đọc được trang"}, []
    res = analyze_artifact(ingest_text(f"{url}\n{page['text']}", SourceType.URL), config)
    review = _review(url, page["text"], config)
    out = {"status": _status(res.score, review, config), "score": res.score, "signs": _signs(res),
           "review": review, "chars": len(page["text"])}
    return out, [("url", u) for u in page["links"]] + [("image", u) for u in page["images"]]


def _probe_image(url: str, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    from assessor.main import analyze_artifact
    from detectors.analyzers.web_live import WebLiveAnalyzer
    from detectors.live_intel import reverse_image
    from detectors.vision_inspect import inspect_product_image
    from intake.main import ingest_image, looks_like_product

    _, raw, err = WebLiveAnalyzer()._safe_fetch_bytes(url, config.web_live)
    if err or not raw:
        return {"status": "not_checked", "detail": err or "không tải được ảnh"}, []
    sha = hashlib.sha256(raw).hexdigest()
    try:
        artifact = ingest_image(raw, SourceType.WEB, config, skip_cloud_ocr=True)
    except RuntimeError:
        artifact = EmailArtifact(
            artifact_id=sha[:16],
            source_format="image",
            source_type=SourceType.WEB,
            body_text="",
            image_sha256=sha,
        )
    res = analyze_artifact(artifact, config)
    out: dict[str, Any] = {"score": res.score, "signs": _signs(res)}
    matched = False
    if looks_like_product(artifact) and config.assistant.allow_network:
        art_sha = artifact.image_sha256 or sha
        status, detail, pages = reverse_image(raw, art_sha)
        out["reverse"] = {"status": status, "detail": detail, "pages": pages[:5]}
        out["vision"] = inspect_product_image(raw, art_sha, config)
        vflags = [
            f for f in ((out.get("vision") or {}).get("authenticity_flags") or [])
            if isinstance(f, str) and f.strip()
        ]
        matched = (status == "hit") or bool(vflags)
    out["status"] = _status(res.score, None, config, matched)
    return out, [("url", u.href) for u in artifact.urls][:5]


def _probe(node: dict, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    key = f"v{PROBE_VERSION}:{node['kind']}:{node['value']}"
    cached = cache_get(config, "probe", key)
    if isinstance(cached, dict):
        return cached["result"], [tuple(c) for c in cached["children"]]
    try:
        result, children = (_probe_url if node["kind"] == "url" else _probe_image)(node["value"], config)
    except Exception as exc:  # noqa: BLE001
        log.warning("probe %s failed: %s", key, exc)
        return {"status": "tool_error", "detail": type(exc).__name__}, []
    if result.get("status") in ("ok", "hit"):
        cache_set(config, "probe", key, {"result": result, "children": children}, ttl_seconds=6 * 3600.0)
    return result, children


def _seeds(store, session_id: str) -> list[dict]:
    seeds: list[dict] = []
    for att in store.get_attachments(session_id):
        raw = store.get_artifact_json(session_id, att["artifact_id"])
        for item in (json.loads(raw).get("urls") or []) if raw else []:
            href = item.get("href") if isinstance(item, dict) else None
            if href:
                seeds.append({"kind": "url", "value": href, "depth": 0, "root": att["artifact_id"], "parent": None})
    return seeds


def based_on(store, session_id: str) -> str:
    return ",".join(sorted(a["artifact_id"] for a in store.get_attachments(session_id)))


def explore_case(store, session_id: str, config: Config) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    frontier: list[dict] = []
    for seed in _seeds(store, session_id):
        if (seed["kind"], seed["value"]) not in seen:
            seen.add((seed["kind"], seed["value"]))
            frontier.append(seed)
    nodes: list[dict] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        while frontier and len(nodes) < MAX_PROBES:
            batch, frontier = frontier[: MAX_PROBES - len(nodes)], []
            for node, (result, children) in zip(batch, pool.map(lambda n: _probe(n, config), batch)):
                node.update(result)
                nodes.append(node)
                if node["depth"] >= MAX_DEPTH:
                    continue
                for kind, value in children:
                    if (kind, value) not in seen:
                        seen.add((kind, value))
                        frontier.append({"kind": kind, "value": value, "depth": node["depth"] + 1,
                                         "root": node["root"], "parent": node["value"]})
    if not nodes or any(n.get("status") in ("ok", "hit") for n in nodes):
        store.set_exploration(session_id, based_on(store, session_id), nodes)
    return nodes


def _label(node: dict) -> str:
    review = node.get("review") or {}
    parts = [CATEGORY_VI.get(review.get("category", ""), "")] if review else []
    if review.get("complaints"):
        parts.append(f"{review['complaints']} bình luận tố cáo")
    reverse = node.get("reverse") or {}
    if reverse.get("status") == "hit":
        parts.append("ảnh đã có trên mạng")
    vflags = [
        f for f in ((node.get("vision") or {}).get("authenticity_flags") or [])
        if isinstance(f, str) and f.strip()
    ]
    if vflags:
        parts.append(f"AI Vision: {', '.join(vflags[:2])}")
    parts += node.get("signs", [])[:2]
    return "; ".join(p for p in parts if p) or node.get("detail") or ""


def exploration_checks(nodes: list[dict]) -> list:
    from assessor.schema import Check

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
        recommendation="Mở phần 'Điều tra sâu' để xem từng trang, bình luận và ảnh đã kiểm tra trước khi chuyển tiền.",
        tags=["explore", "linked-content"],
    )
