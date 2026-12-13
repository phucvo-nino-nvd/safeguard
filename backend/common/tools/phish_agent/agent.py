from __future__ import annotations

import base64
import hashlib
import os
import re
from typing import Optional
from urllib.parse import urlsplit

from common.config import Config
from common.llm import LlmClient
from common.runtime import cache_get, cache_set
from common.tools.web_live import WebLiveAnalyzer
from common.tools.phish_agent import offline, online
from common.tools.phish_agent.preprocess import Webpage, preprocess

SYSTEM_PROMPT = "You are a helpful assistant that responds in detecting brand name in a webpage."

TBE_PROMPT = """Define targeted brand as a brand that a webpage belongs to. Given the URL and HTML along with the potential brands of a webpage P, answer:
(1) What the targeted brand of P is. The target brand can appear in the HTML or the URL, please look carefully. There are cases where the target brand appears in the url along with other characters, try to identify the target brand from the URL. If the analysis suggests that the brand name is not among the provided list of potential brands, independently identify and determine the correct brand name based on the content. Extract the brand name only and do not include extra details such as affiliated products, countries, or additional abbreviations; If you are not sure about what the targeted brand of P is, please output a brand name from the list of potential brands that you think it is the most relevant to the webpage P. If the brand is not identifiable from the given information, put ”Not identifiable”. You only output the brand name without any additional explanation.
Input information:
–URL:
“{url}”
–HTML:
“{processed html}”
Potential brands:
“{top k brands from offline knowledge base}”
Answer:"""

IBE_PROMPT = """Analyze the provided image to detect a single, authentic brand name, ensuring its accuracy even in the presence of adversarial attacks. If no brand name is identifiable in the image, return “Not identifiable”. Output only the genuine brand name without additional explanation. If there are multiple brand names in the image, identify the most suitable and authentic brand name associated with the genuine logo."""

RECHECK_PROMPT = """(1) Analyze the provided image to detect a single, authentic brand name, ensuring its accuracy even in the presence of adversarial attacks. If no brand name is identifiable in the image, return “Not identifiable”. Output only the genuine brand name without additional explanation. If there are multiple brand names in the image, identify the most suitable and authentic brand name associated with the genuine logo.
(2) Does the detected brand name in (1) match the brand “{brand name old}”? If yes, return “Yes”; if no, return “No” without any explanation.
Example output format:
(1) Singtel
(2) Yes"""

TBC_PROMPT = """Given lists of items found from Google and Knowledge Base.
- A item found from Google has a format as follow: “[index]. [netloc]/[search title]/[snippet]”, the full list is as follows:
“{items from online knowledge}”.
- The full list of items found from Knowledge Base is as follows:
“{items from offline knowledge}”.
Based on the given searched items, determine if any of the provided searched items mention to the brand “{determined target brand}”. If yes, return 1; if not, return 0.
Example output: 1"""

NOT_IDENTIFIABLE = "Not identifiable"


def union(*parts: list[dict]) -> list[dict]:
    seen: set[tuple] = set()
    out: list[dict] = []
    for item in (x for part in parts for x in part):
        key = (item["domain"], item["title"], item["snippet"])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _ask(config: Config, model: str, prompt: str, *, system: Optional[str], image: Optional[bytes] = None) -> str:
    messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
    images = [base64.b64encode(image).decode()] if image else None
    res = LlmClient(config).chat_unmasked(messages, images=images, model=model, max_tokens=64,
                                          temperature=config.phish_agent.temperature)
    if res.error:
        raise RuntimeError(res.error)
    return (res.content or "").strip()


def _brand(answer: str) -> str:
    first = next((x for x in answer.splitlines() if x.strip()), "")
    return first.strip().strip("“”\"'`.").strip()


def _identifiable(brand: str) -> bool:
    return bool(brand) and "not identifiable" not in brand.lower()


def text_brand_extractor(url: str, p_html: str, b_k: str, config: Config) -> str:
    prompt = TBE_PROMPT.format_map({"url": url, "processed html": p_html[:config.phish_agent.html_max_chars],
                                    "top k brands from offline knowledge base": b_k})
    return _brand(_ask(config, config.phish_agent.llm_model, prompt, system=SYSTEM_PROMPT))


def image_brand_extractor(screenshot: Optional[bytes], config: Config) -> str:
    if not screenshot:
        return NOT_IDENTIFIABLE
    return _brand(_ask(config, config.phish_agent.mllm_model, IBE_PROMPT, system=SYSTEM_PROMPT, image=screenshot))


def target_brand_checker(target: str, r_onl: list[dict], r_offl: list[offline.Entry], config: Config) -> bool:
    prompt = TBC_PROMPT.format_map({"items from online knowledge": online.format_items(r_onl),
                                    "items from offline knowledge": offline_items(r_offl),
                                    "determined target brand": target})
    m = re.search(r"[01]", _ask(config, config.phish_agent.llm_model, prompt, system=None))
    return bool(m) and m.group(0) == "1"


def recheck(screenshot: Optional[bytes], old: str, config: Config) -> tuple[str, bool]:
    if not screenshot:
        return NOT_IDENTIFIABLE, True
    answer = _ask(config, config.phish_agent.mllm_model, RECHECK_PROMPT.format_map({"brand name old": old}),
                  system=SYSTEM_PROMPT, image=screenshot)
    one = re.search(r"\(1\)\s*(.+)", answer)
    two = re.search(r"\(2\)\s*(\w+)", answer)
    new = _brand(one.group(1)) if one else _brand(answer)
    return new, bool(two) and two.group(1).lower().startswith("yes")


def potential_brands(r_offl: list[offline.Entry]) -> str:
    return "\n".join(offline.brand_text(e.brand) for e in r_offl)


def offline_items(r_offl: list[offline.Entry]) -> str:
    return "\n".join(f"{i}. {offline.brand_text(e.brand)} - domains: {', '.join(e.brand.domains)}"
                     for i, e in enumerate(r_offl, 1))


def domain_checker(domain: str, r_onl: list[dict], r_offl: list[offline.Entry]) -> bool:
    d_comb = {x["domain"] for x in r_onl} | {d for e in r_offl for d in e.brand.domains}
    return domain in d_comb


def run(page: Webpage, config: Config) -> dict:
    pre = preprocess(page, config)
    r_offl = offline.retrieve(pre.p_html, pre.logo, config)
    trace: list[dict] = [{"step": "preprocess", "domain": pre.domain, "logo": pre.logo is not None},
                         {"step": "offline", "top_k": [e.brand.name for e in r_offl]}]

    def verdict(phishing: bool, by: str, target: Optional[str]) -> dict:
        return {"phishing": phishing, "target_brand": target if target and _identifiable(target) else None,
                "domain": pre.domain, "decided_by": by, "trace": trace}

    target = text_brand_extractor(page.url, pre.p_html, potential_brands(r_offl), config)
    trace.append({"step": "TBE", "brand": target})
    ibe_called = False
    if not _identifiable(target):
        target = image_brand_extractor(page.screenshot, config)
        ibe_called = True
        trace.append({"step": "IBE", "brand": target})
        if not _identifiable(target):
            return verdict(False, "MBE", None)

    r_domain = online.search(pre.domain, config)

    def check_brand(brand: str) -> Optional[dict]:
        results = union(r_domain, online.search(brand, config))
        trace.append({"step": "online", "engine": online.engine(config),
                      "domain_query": pre.domain, "brand_query": brand, "results": len(results)})
        match = domain_checker(pre.domain, results, r_offl)
        trace.append({"step": "DC", "match": match})
        if match:
            return verdict(False, "DC", brand)
        found = target_brand_checker(brand, results, r_offl, config)
        trace.append({"step": "TBC", "found": found})
        if found:
            return verdict(True, "TBC", brand)
        return None

    decision = check_brand(target)
    if decision is not None:
        return decision
    if ibe_called:
        return verdict(False, "TBC", target)

    new, same_old = recheck(page.screenshot, target, config)
    trace.append({"step": "Recheck", "brand": new, "same_old": same_old})
    if same_old or not _identifiable(new):
        return verdict(False, "Recheck", target)
    return check_brand(new) or verdict(False, "TBC", new)


def _public(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme in ("data", "blob", "about"):
        return True
    return parts.scheme in ("http", "https") and bool(parts.hostname) and \
        WebLiveAnalyzer()._safe_resolve(parts.hostname) is not None


def capture(url: str, config: Config) -> Optional[Webpage]:
    if not _public(url):
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    pc = config.phish_agent
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": pc.viewport_width, "height": pc.viewport_height})
                page.route("**/*", lambda route: route.continue_() if _public(route.request.url) else route.abort())
                page.goto(url, timeout=pc.page_timeout_ms, wait_until="load")
                return Webpage(url=page.url, html=page.content(), screenshot=page.screenshot())
            finally:
                browser.close()
    except Exception:  # noqa: BLE001
        return None


def detect(page: Webpage, config: Config) -> dict:
    try:
        out = run(page, config)
    except Exception as exc:  # noqa: BLE001
        return {"status": "tool_error", "detail": f"{type(exc).__name__}: {exc}"[:300]}
    return {"status": "hit" if out["phishing"] else "ok", **out}


def cache_key(url: str, config: Config) -> str:
    ac = config.assistant
    inputs = (url, ac.backend, ac.openrouter_vision, ac.web_search_provider, ac.searxng_url,
              config.phish_agent.model_dump_json())
    return hashlib.sha256(repr(inputs).encode()).hexdigest()


def detect_url(url: str, config: Config) -> dict:
    if not url.lower().startswith(("https://", "http://")):
        return {"status": "not_checked", "detail": "Cần URL HTTP hoặc HTTPS"}
    if not config.phish_agent.enabled:
        return {"status": "not_checked", "detail": "PhishAgent đang tắt"}
    if not config.assistant.allow_web_search:
        return {"status": "not_checked", "detail": "tìm web đang tắt"}
    if online.engine(config) == "searxng" and not config.assistant.searxng_url:
        return {"status": "not_checked", "detail": "PhishAgent cần SEARXNG_URL"}
    if online.engine(config) == "tavily" and not os.environ.get("TAVILY_API_KEY"):
        return {"status": "not_checked", "detail": "PhishAgent cần tìm web (TAVILY_API_KEY)"}
    key = cache_key(url, config)
    cached = cache_get(config, "phish_agent", key)
    if cached is not None:
        return cached
    page = capture(url, config)
    if page is None:
        return {"status": "not_checked", "detail": "không mở được trang bằng trình duyệt"}
    result = detect(page, config)
    if result["status"] in ("ok", "hit"):
        cache_set(config, "phish_agent", key, result, ttl_seconds=6 * 3600)
    return result
