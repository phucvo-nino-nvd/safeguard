from __future__ import annotations

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional
from urllib.parse import urlsplit

from common.runtime import cache_get, cache_set
from common.config import Config
from common.schema import SourceType
from common.tools.phish_agent.agent import cache_key, detect_url


PROBE_VERSION = 9
MAX_DEPTH = 2
MAX_PROBES = 20
MAX_REVIEW_CHARS = 120_000
MAX_NODE_TEXT = 3000
RISKY_CATEGORIES = {"gambling", "investment_scam", "adult"}
CATEGORY_VI = {
    "shop": "trang bán hàng", "marketplace_listing": "tin rao trên sàn", "social_post": "bài mạng xã hội",
    "gambling": "trang cờ bạc", "ads": "trang quảng cáo",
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
    from common.llm import LlmClient

    client = LlmClient(config)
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


def _status(res, review: Optional[dict], extra_hit: bool = False) -> str:
    risky = bool(review) and (review.get("risk") == "high" or review.get("category") in RISKY_CATEGORIES
                              or int(review.get("complaints") or 0) >= 3)
    flagged = any(_SEVERITY_RANK.get(str(f.severity), 0) >= _SEVERITY_RANK["high"] for f in res.findings)
    return "hit" if extra_hit or risky or flagged else "ok"


def _probe_url(url: str, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    from phases.investigator.main import analyze_local
    from common.tools.web_live import read_page
    from phases.extractor.main import ingest_text

    phish = detect_url(url, config)
    hit = phish["status"] == "hit"
    flag = [f"Trang giả mạo {phish.get('target_brand') or 'thương hiệu'} (PhishAgent)"] if hit else []
    page = read_page(url, config)
    if not page:
        if hit:
            return {"status": "hit", "signs": flag, "review": None, "phish": phish, "chars": 0, "text": ""}, []
        return {"status": "not_checked", "detail": "không đọc được trang", "phish": phish}, []
    res = analyze_local(ingest_text(f"{url}\n{page['text']}", SourceType.URL), config)
    review = _review(url, page["text"], config)
    out = {"status": _status(res, review, hit), "signs": [*flag, *_signs(res)][:4], "review": review,
           "phish": phish, "chars": len(page["text"]), "text": page["text"][:MAX_NODE_TEXT]}
    if _official(url, config):
        return out, []
    return out, [("url", u) for u in page["links"]] + [("image", u) for u in page["images"]]


def _official(url: str, config: Config) -> bool:
    from common.domains import registered_domain
    from common.tools.platform_verify import PlatformVerifyAnalyzer

    dataset = PlatformVerifyAnalyzer()._load_dataset(config)
    host = (urlsplit(url).hostname or "").lower()
    return bool(dataset and host and registered_domain(host) in dataset[1])


def _probe_image(url: str, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    from phases.investigator.main import analyze_local
    from common.tools.web_live import WebLiveAnalyzer
    from common.tools.reverse_image import reverse_image
    from common.tools.vision_inspect import inspect_product_image
    from phases.extractor.main import evidence_text, ingest_image, looks_like_product

    _, raw, err = WebLiveAnalyzer()._safe_fetch_bytes(url, config.web_live)
    if err or not raw:
        return {"status": "not_checked", "detail": err or "không tải được ảnh"}, []
    artifact = ingest_image(raw, SourceType.WEB, config)
    res = analyze_local(artifact, config)
    out: dict[str, Any] = {"signs": _signs(res),
                           "text": evidence_text(artifact)[:MAX_NODE_TEXT]}
    matched = False
    if looks_like_product(artifact):
        sha = artifact.image_sha256 or ""
        status, detail, pages = reverse_image(raw, sha)
        out["reverse"] = {"status": status, "detail": detail, "pages": pages[:5]}
        out["vision"] = inspect_product_image(raw, sha, config)
        matched = status == "hit"
    out["status"] = _status(res, None, matched)
    return out, [("url", u.href) for u in artifact.urls][:5]


def _probe(node: dict, config: Config) -> tuple[dict, list[tuple[str, str]]]:
    ac = config.assistant
    key = f"v{PROBE_VERSION}:{ac.web_search_provider}:{ac.searxng_url}:{node['kind']}:{node['value']}"
    if node["kind"] == "url":
        key += ":" + cache_key(node["value"], config)
    else:
        key += f":{ac.backend}:{ac.openrouter_vision}:{ac.cloud_vision_model}"
    cached = cache_get(config, "probe", key)
    if isinstance(cached, dict):
        return cached["result"], [tuple(c) for c in cached["children"]]
    try:
        result, children = (_probe_url if node["kind"] == "url" else _probe_image)(node["value"], config)
    except Exception as exc:  # noqa: BLE001
        return {"status": "tool_error", "detail": type(exc).__name__}, []
    if (result.get("status") in ("ok", "hit")
            and result.get("phish", {}).get("status", "ok") in ("ok", "hit")
            and result.get("vision", {}).get("status", "ok") == "ok"):
        cache_set(config, "probe", key, {"result": result, "children": children}, ttl_seconds=6 * 3600.0)
    return result, children


def _seeds(store, session_id: str) -> list[dict]:
    seeds: list[dict] = []
    for att in store.get_attachments(session_id):
        raw = store.get_artifact_json(session_id, att["artifact_id"])
        items = (json.loads(raw).get("urls") or []) if raw else []
        for item in items[:1] if att.get("kind") == "url" else items:
            href = item.get("href") if isinstance(item, dict) else None
            if href:
                seeds.append({"kind": "url", "value": href, "depth": 0, "root": att["artifact_id"], "parent": None,
                              "in_evidence": att.get("kind") == "url"})
    return seeds


def based_on(store, session_id: str) -> str:
    return f"v{PROBE_VERSION}:" + ",".join(sorted(a["artifact_id"] for a in store.get_attachments(session_id)))


def node_id(root: str, value: str) -> str:
    return f"{root}~{hashlib.sha1(value.encode()).hexdigest()[:8]}"


def fresh_nodes(store, session_id: str) -> Optional[list[dict]]:
    explored = store.get_exploration(session_id)
    return explored["nodes"] if explored and explored["based_on"] == based_on(store, session_id) else None


def explore_case(store, session_id: str, config: Config) -> list[dict]:
    if not config.assistant.allow_web_search:
        store.set_exploration(session_id, based_on(store, session_id), [])
        return []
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
                node.update(result, id=node_id(node["root"], node["value"]))
                nodes.append(node)
                if node["depth"] >= MAX_DEPTH:
                    continue
                for kind, value in children:
                    if (kind, value) not in seen:
                        seen.add((kind, value))
                        frontier.append({"kind": kind, "value": value, "depth": node["depth"] + 1,
                                         "root": node["root"], "parent": node["value"]})
    store.set_exploration(session_id, based_on(store, session_id), nodes)
    return nodes
