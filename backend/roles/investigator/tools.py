from __future__ import annotations

import base64
import functools
import re
from urllib.parse import urlsplit

from langchain_core.tools import BaseTool, StructuredTool

from common.config import Config
from roles.investigator.schema import Resolver, Tool


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_TAG_RE = re.compile(r"<[^>]+>")




def _sev(f) -> str:
    return f.severity if isinstance(f.severity, str) else f.severity.value


def _summarize(result) -> dict:
    findings = sorted(result.findings, key=lambda f: _SEV_RANK.get(_sev(f), 0), reverse=True)
    return {
        "top_findings": [
            {"id": f.id, "severity": _sev(f), "title": f.title, "technique": f.attack_technique}
            for f in findings if _sev(f) != "info"
        ][:8],
        "iocs": [{"type": i.type, "value": i.defanged or i.value, "reputation": i.reputation}
                 for i in result.iocs[:12]],
    }


def _excerpt(html: str, limit: int = 600) -> str:
    text = _TAG_RE.sub(" ", html or "")
    return " ".join(text.split())[:limit]


def _t_analyze_content(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.schema import SourceType
    from roles.extractor.main import ingest_text, ingest_url
    from roles.guardrail.main import analyze_artifact, analyze_bytes

    kind = (args.get("kind") or "text").lower()
    value = (args.get("value") or "").strip()
    aid = (args.get("artifact_id") or "").strip()
    if aid or kind == "artifact":
        rid = aid or value
        res = resolver(rid) if resolver else None
        if not res:
            return {"error": f"unknown artifact_id {rid!r}; use the id from the attachments note"}
        return _summarize(res)
    if kind == "url":
        return _summarize(analyze_artifact(ingest_url(value), config))
    if kind in ("eml", "email", "eml_base64"):
        raw = base64.b64decode(value) if kind == "eml_base64" else value.encode("utf-8", "ignore")
        return _summarize(analyze_bytes(raw, config)[1])
    return _summarize(analyze_artifact(ingest_text(value, SourceType.CHAT), config))


def _t_fetch_page(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.web_live import WebLiveAnalyzer, detect_credential_form

    url = (args.get("url") or "").strip()
    final_url, html, error = WebLiveAnalyzer()._safe_fetch(url, config.web_live)
    if error:
        return {"error": error, "url": url}
    return {"final_url": final_url, "bytes": len(html),
            "has_credential_form": detect_credential_form(html), "text_excerpt": _excerpt(html)}


def _t_web_search(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.websearch import web_search

    return {"results": web_search(args.get("query") or "", config)}


def _host(value: str) -> str:
    v = (value or "").strip()
    return (urlsplit(v if "://" in v else "http://" + v).hostname or "").lower().strip(".")


def _t_check_url_reputation(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.domains import registered_domain
    from detectors import live_intel

    url = (args.get("url") or "").strip()
    host = _host(url)
    if (registered_domain(host) or host) in config.url.shorteners:
        host = ""
    runs = {
        "safe_browsing": live_intel.safe_browsing(url),
        "urlhaus": live_intel.urlhaus(url, host),
        "virustotal": live_intel.virustotal(url, registered_domain(host) or host),
    }
    sources = {k: {"status": s, "detail": d} for k, (s, d) in runs.items()}
    statuses = [v["status"] for v in sources.values()]
    status = next((s for s in ("hit", "no_match", "tool_error") if s in statuses), "not_checked")
    detail = "; ".join(f"{k}: {v['detail']}" for k, v in sources.items()
                       if v["detail"] and (status != "hit" or v["status"] == "hit")) or None
    return {"status": status, "detail": detail, "sources": sources}


def _t_expand_short_link(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.live_intel import expand_shortlink

    status, detail = expand_shortlink((args.get("url") or "").strip(), config)
    if status == "no_match":
        return {"status": "ok", "detail": None, "final_url": detail}
    return {"status": status, "detail": detail, "final_url": None}


def _t_check_official_domain(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.domains import registered_domain
    from detectors.platform_verify import PlatformVerifyAnalyzer

    host = _host(args.get("domain_or_url") or "")
    if not host:
        return {"status": "tool_error", "detail": "no host in input"}
    analyzer = PlatformVerifyAnalyzer()
    dataset = analyzer._load_dataset(config)
    if dataset is None:
        return {"status": "not_checked", "detail": "official domain dataset missing"}
    findings = analyzer._check_host(host, *dataset, config)
    reg = registered_domain(host) or host
    if not findings:
        return {"status": "no_match", "detail": "not an official domain and no tracked brand evoked",
                "registered_domain": reg, "brand": None}
    ev = findings[0].evidence or {}
    return {
        "status": "ok" if findings[0].id == "BRAND_VERIFIED_OFFICIAL" else "hit",
        "detail": findings[0].title,
        "registered_domain": reg,
        "brand": ev.get("brand") or ev.get("evoked_brand"),
        "official_domains": ev.get("official_domains") or [d for d in [ev.get("official_domain")] if d],
        "signals": [f.id for f in findings],
    }


def _t_lookup_threat_intel(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.threat_feeds import ThreatIntelStore

    kind = args.get("kind")
    if kind not in ("url", "domain", "phone", "bank_account"):
        return {"status": "tool_error", "detail": f"unknown kind: {kind!r}"}
    store = ThreatIntelStore(config)
    try:
        rep = getattr(store, f"lookup_{kind}")(args.get("value") or "")
    finally:
        store.close()
    status = {"malicious": "hit", "clean": "ok"}.get(rep["reputation"], "no_match")
    return {"status": status, "detail": rep["detail"], "reputation": rep["reputation"], "sources": rep["sources"]}


def _t_check_bank_account(args: dict, config: Config, resolver: Resolver) -> dict:
    from roles.guardrail.main import bank_account_reputation

    findings, checks = bank_account_reputation(
        None, [{"account_number": str(args.get("account_number") or ""), "bank_name": args.get("bank_name")}], config)
    if not checks:
        return {"status": "not_checked", "detail": "account number needs at least 6 digits"}
    c = checks[0]
    ac = config.assistant
    return {
        "status": c.status,
        "detail": c.detail,
        "account": c.target,
        "holder_name": args.get("holder_name"),
        "url": c.url,
        "web_searched": ac.allow_web_search,
        "reports": [f.evidence.get("results") or f.evidence.get("sources") for f in findings],
    }


def _t_check_market_price(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.market_price import check_market_price
    from common.schema import Fact, TransactionFacts

    product = (args.get("product") or "").strip()
    price = int(args.get("asking_price_vnd") or 0)
    deal_type = args.get("deal_type") if args.get("deal_type") in ("electronics", "lodging", "rental") else "other"
    facts = TransactionFacts(
        deal_type=deal_type,
        product=Fact(value=product, source="agent", quote=product) if product else None,
        asking_price=Fact(value=str(price), source="agent", quote=str(price)),
        asking_price_vnd=price,
    )
    findings, checks = check_market_price(facts, config)
    if not checks:
        return {"status": "not_checked", "detail": "need a product name and a positive price"}
    c = checks[0]
    ev = findings[0].evidence if findings else {}
    return {
        "status": "no_match" if c.status == "miss" else c.status,
        "detail": c.detail,
        "url": c.url,
        **{k: ev[k] for k in ("min_vnd", "median_vnd", "max_vnd", "diff_pct", "sample_count", "sources") if k in ev},
    }


def _t_parse_vietqr(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.vietqr import parse_vietqr

    info = parse_vietqr(args.get("payload") or "")
    if not info:
        return {"status": "no_match", "detail": "not a VietQR / MoMo QR payload"}
    if info.get("crc_valid") is False:
        return {"status": "hit", "detail": "CRC checksum mismatch: the QR payload was altered", **info}
    return {"status": "ok", "detail": None, **info}


def _t_find_place(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.live_intel import place_search

    status, places = place_search(args.get("query") or "")
    if status == "not_checked":
        return {"status": status, "detail": "missing GOOGLE_PLACE_API_KEY"}
    if status == "tool_error":
        return {"status": status, "detail": (places[0] if places else {}).get("error")}
    if not places:
        return {"status": "no_match", "detail": "no place found", "places": []}
    return {"status": "ok", "detail": None, "places": [{
        "name": (p.get("displayName") or {}).get("text"),
        "address": p.get("formattedAddress"),
        "types": p.get("types", []),
        "rating": p.get("rating"),
        "rating_count": p.get("userRatingCount"),
        "maps_url": p.get("googleMapsUri"),
        "reviews": [((r.get("text") or {}).get("text") or "")[:200] for r in (p.get("reviews") or [])[:3]],
    } for p in places]}


def _obj(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required}


REGISTRY: dict[str, Tool] = {t.name: t for t in [
    Tool("analyze_content", None,
         "Chạy phân tích tĩnh đầy đủ cho một bằng chứng và trả về findings/IOCs. "
         "Với tệp ĐÃ TẢI LÊN, truyền artifact_id của nó lấy từ khối <case>: sẽ trả về "
         "phân tích đã tính sẵn. KHÔNG dán tên tệp vào dưới dạng text/eml.",
         _obj({"kind": {"type": "string", "enum": ["text", "url", "eml", "eml_base64", "artifact"]},
               "value": {"type": "string", "description": "văn bản/url/eml thô (bỏ qua khi có artifact_id)"},
               "artifact_id": {"type": "string",
                               "description": "id của một bằng chứng đã đính kèm; khi có, trả về "
                                              "phân tích đã lưu của nó bất kể kind"}}, ["kind"]),
         _t_analyze_content),
    Tool("fetch_page", "allow_web_search",
         "Tải an toàn cấu trúc một trang (không JS, không form, có chặn SSRF). Cần bật tìm kiếm web.",
         _obj({"url": {"type": "string"}}, ["url"]),
         _t_fetch_page),
    Tool("web_search", "allow_web_search",
         "Tìm trên web để đối chiếu một tên miền/thương hiệu/lời khẳng định. Cần bật tìm kiếm web.",
         _obj({"query": {"type": "string"}}, ["query"]),
         _t_web_search),
    Tool("check_url_reputation", "allow_web_search",
         "Kiểm tra một URL đầy đủ với Google Safe Browsing, URLhaus và VirusTotal. Dùng cho mọi link người bán "
         "gửi. Trả về status theo từng nguồn; status 'hit' nếu có nguồn gắn cờ lừa đảo/mã độc, "
         "'not_checked' khi thiếu API key.",
         _obj({"url": {"type": "string", "description": "URL đầy đủ, có cả scheme"}}, ["url"]),
         _t_check_url_reputation),
    Tool("expand_short_link", "allow_web_search",
         "Lần theo link rút gọn (bit.ly, tinyurl, s.id...) tới đích thật mà không mở trang. "
         "Dùng trước khi kiểm tra một URL rút gọn. Trả về final_url (status 'ok').",
         _obj({"url": {"type": "string"}}, ["url"]),
         _t_expand_short_link),
    Tool("check_official_domain", None,
         "Kiểm tra offline xem một tên miền hay URL là tên miền chính thức của thương hiệu/nền tảng được theo dõi (Shopee, "
         "ngân hàng, MoMo, Agoda...) hay là tên miền nhái. status 'ok' = chính thức, 'hit' = mạo danh hoặc "
         "nhái tên miền, 'no_match' = tên miền không liên quan.",
         _obj({"domain_or_url": {"type": "string"}}, ["domain_or_url"]),
         _t_check_official_domain),
    Tool("lookup_threat_intel", None,
         "Tra offline một url, tên miền, số điện thoại hay tài khoản ngân hàng trong danh sách lừa đảo/phishing cục bộ. "
         "status 'hit' = bị liệt kê là độc hại, 'ok' = nằm trong danh sách tin cậy, 'no_match' = chưa biết.",
         _obj({"value": {"type": "string"},
               "kind": {"type": "string", "enum": ["url", "domain", "phone", "bank_account"]}}, ["value", "kind"]),
         _t_lookup_threat_intel),
    Tool("check_bank_account", None,
         "Kiểm tra số tài khoản nhận tiền (STK) có bị tố lừa đảo không: tra danh sách lừa đảo cục bộ trước, rồi (khi bật "
         "tìm kiếm web) tìm số đó trên web kèm các từ về lừa đảo. status 'hit' = đã bị tố lừa đảo.",
         _obj({"account_number": {"type": "string"},
               "bank_name": {"type": "string", "description": "tên ngân hàng hoặc BIN, không bắt buộc"},
               "holder_name": {"type": "string", "description": "tên chủ tài khoản, không bắt buộc"}},
              ["account_number"]),
         _t_check_bank_account),
    Tool("check_market_price", "allow_web_search",
         "So giá rao (VND) với giá thị trường của món hàng tìm được trên web. Dùng "
         "deal_type 'lodging' cho một đêm khách sạn/homestay, còn lại món hàng được định giá như đồ cũ. "
         "status 'hit' = thấp đáng ngờ so với thị trường, 'ok' = nằm trong khoảng giá thị trường (trả về median/min/max).",
         _obj({"product": {"type": "string"},
               "asking_price_vnd": {"type": "integer"},
               "deal_type": {"type": "string", "enum": ["electronics", "lodging", "rental", "other"]}},
              ["product", "asking_price_vnd"]),
         _t_check_market_price),
    Tool("parse_vietqr", None,
         "Giải mã chuỗi payload VietQR (EMVCo) hoặc QR MoMo thành BIN/tên ngân hàng, số tài khoản, số tiền, "
         "tên người nhận và nội dung chuyển khoản. status 'hit' nếu checksum sai (QR bị sửa).",
         _obj({"payload": {"type": "string"}}, ["payload"]),
         _t_parse_vietqr),
    Tool("find_place", "allow_web_search",
         "Tìm khách sạn, homestay hay shop trên Google Places để xác minh nó có thật. Trả về tên, địa chỉ, "
         "số sao, link Google Maps và vài đánh giá.",
         _obj({"query": {"type": "string", "description": "tên địa điểm kèm thành phố/địa chỉ"}}, ["query"]),
         _t_find_place),
]}

TOOL_NAMES: tuple[str, ...] = tuple(REGISTRY)


def _permitted(tool: Tool, config: Config) -> bool:
    ac = config.assistant
    return tool.permission is None or bool(getattr(ac, tool.permission))


def enabled_tools(config: Config) -> list[dict]:
    ac = config.assistant
    return [{"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in REGISTRY.values() if t.name in ac.allowed_tools and _permitted(t, config)]


def call_tool(name: str, arguments: dict, config: Config, resolver: Resolver = None) -> dict:
    tool = REGISTRY.get(name)
    if tool is None:
        return {"error": f"unknown tool: {name}"}
    if name not in config.assistant.allowed_tools:
        return {"error": f"tool not allowed: {name}"}
    if not _permitted(tool, config):
        return {"error": f"permission denied: {name} (enable it in Settings)"}
    try:
        return tool.fn(arguments or {}, config, resolver)
    except Exception as exc:  # noqa: BLE001 — a tool must never crash the loop
        return {"status": "tool_error", "detail": type(exc).__name__, "error": f"{type(exc).__name__}: {exc}"}


def _agent_call(name: str, config: Config, **kwargs) -> dict:
    return call_tool(name, kwargs, config, resolver=None)


def make_tools(config: Config) -> list[BaseTool]:
    ac = config.assistant
    return [StructuredTool.from_function(func=functools.partial(_agent_call, t.name, config), name=t.name,
                                         description=t.description, args_schema=t.parameters)
            for t in REGISTRY.values() if t.name in ac.allowed_tools and _permitted(t, config)]
