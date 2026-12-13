from __future__ import annotations

from urllib.parse import urlsplit

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params


def _host(value: str) -> str:
    v = (value or "").strip()
    return (urlsplit(v if "://" in v else "http://" + v).hostname or "").lower().strip(".")


def _t_check_url_reputation(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.domains import registered_domain
    import common.tools.url_reputation as url_reputation

    url = (args.get("url") or "").strip()
    host = _host(url)
    if (registered_domain(host) or host) in config.url.shorteners:
        host = ""
    runs = {
        "safe_browsing": url_reputation.safe_browsing(url),
        "urlhaus": url_reputation.urlhaus(url, host),
        "virustotal": url_reputation.virustotal(url, registered_domain(host) or host),
    }
    sources = {k: {"status": s, "detail": d} for k, (s, d) in runs.items()}
    statuses = [v["status"] for v in sources.values()]
    status = next((s for s in ("hit", "no_match", "tool_error") if s in statuses), "not_checked")
    detail = "; ".join(f"{k}: {v['detail']}" for k, v in sources.items()
                       if v["detail"] and (status != "hit" or v["status"] == "hit")) or None
    failed = {k: v["status"] for k, v in sources.items() if v["status"] in ("tool_error", "not_checked")}
    return {"status": status, "detail": detail, "sources": sources, **({"failed": failed} if failed else {})}


def _t_expand_short_link(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.tools.url_reputation import expand_shortlink

    status, detail = expand_shortlink((args.get("url") or "").strip(), config)
    if status == "no_match":
        return {"status": "ok", "detail": None, "final_url": detail}
    return {"status": status, "detail": detail, "final_url": None}


def _t_check_official_domain(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.domains import registered_domain
    from common.tools.platform_verify import PlatformVerifyAnalyzer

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


def _phish_agent(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.tools.phish_agent.agent import detect_url

    return detect_url(args["url"].strip(), config)


TOOLS = [
    Tool("phish_agent", "allow_web_search",
         "Kiểm tra URL có giả mạo thương hiệu hay không bằng PhishAgent. Chỉ dùng URL HTTP(S) có trong bằng chứng.",
         params({"url": {"type": "string"}}, ["url"]), _phish_agent),
    Tool("check_url_reputation", "allow_web_search",
         "Kiểm tra URL đầy đủ với Google Safe Browsing, URLhaus và VirusTotal khi chưa rõ uy tín, "
         "kể cả khi không mở được trang. 'hit' nếu có nguồn gắn cờ lừa đảo/mã độc, "
         "'not_checked' khi thiếu API key.",
         params({"url": {"type": "string", "description": "URL đầy đủ, có cả scheme"}}, ["url"]),
         _t_check_url_reputation),
    Tool("expand_short_link", "allow_web_search",
         "Lần theo link rút gọn (bit.ly, tinyurl, s.id...) tới đích thật mà không mở trang. "
         "Dùng trước khi kiểm tra một URL rút gọn. Trả về final_url (status 'ok').",
         params({"url": {"type": "string"}}, ["url"]),
         _t_expand_short_link),
    Tool("check_official_domain", None,
         "Kiểm tra offline xem một tên miền hay URL là tên miền chính thức của thương hiệu/nền tảng được theo dõi (Shopee, "
         "ngân hàng, MoMo, Agoda...) hay là tên miền nhái. status 'ok' = chính thức, 'hit' = mạo danh hoặc "
         "nhái tên miền, 'no_match' = tên miền không liên quan.",
         params({"domain_or_url": {"type": "string"}}, ["domain_or_url"]),
         _t_check_official_domain),
]
