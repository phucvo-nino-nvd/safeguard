from __future__ import annotations

import base64
import re
from typing import Optional

from common.config import Config
from common.llm.internet import InternetClient
from phases.extractor.tools.phish_agent import offline, online
from phases.extractor.tools.phish_agent.preprocess import Webpage, preprocess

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


def fill(template: str, values: dict[str, str]) -> str:
    pattern = re.compile("|".join(re.escape("{" + k + "}") for k in values))
    return pattern.sub(lambda m: values[m.group(0)[1:-1]], template)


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
    client = InternetClient(config)
    if not client.available():
        raise RuntimeError("no LLM API key")
    res = client.chat(messages, images, None, model_override=model, max_tokens=64,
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
    prompt = fill(TBE_PROMPT, {"url": url, "processed html": p_html[:config.phish_agent.html_max_chars],
                               "top k brands from offline knowledge base": b_k})
    return _brand(_ask(config, config.phish_agent.llm_model, prompt, system=SYSTEM_PROMPT))


def image_brand_extractor(screenshot: Optional[bytes], config: Config) -> str:
    if not screenshot:
        return NOT_IDENTIFIABLE
    return _brand(_ask(config, config.phish_agent.mllm_model, IBE_PROMPT, system=SYSTEM_PROMPT, image=screenshot))


def target_brand_checker(target: str, r_onl: list[dict], r_offl: list[offline.Entry], config: Config) -> bool:
    prompt = fill(TBC_PROMPT, {"items from online knowledge": online.format_items(r_onl),
                               "items from offline knowledge": offline_items(r_offl),
                               "determined target brand": target})
    m = re.search(r"[01]", _ask(config, config.phish_agent.llm_model, prompt, system=None))
    return bool(m) and m.group(0) == "1"


def recheck(screenshot: Optional[bytes], old: str, config: Config) -> tuple[str, bool]:
    if not screenshot:
        return NOT_IDENTIFIABLE, True
    answer = _ask(config, config.phish_agent.mllm_model, fill(RECHECK_PROMPT, {"brand name old": old}),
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

    r_domain, r_brand, engine = online.online_knowledge(pre.domain, target, config)
    r_onl = union(r_domain, r_brand)
    trace.append({"step": "online", "engine": engine, "domain_query": pre.domain, "brand_query": target,
                  "results": len(r_onl)})
    if domain_checker(pre.domain, r_onl, r_offl):
        trace.append({"step": "DC", "match": True})
        return verdict(False, "DC", target)
    trace.append({"step": "DC", "match": False})
    if target_brand_checker(target, r_onl, r_offl, config):
        trace.append({"step": "TBC", "found": True})
        return verdict(True, "TBC", target)
    trace.append({"step": "TBC", "found": False})
    if ibe_called:
        return verdict(False, "TBC", target)

    new, same_old = recheck(page.screenshot, target, config)
    trace.append({"step": "Recheck", "brand": new, "same_old": same_old})
    if same_old or not _identifiable(new):
        return verdict(False, "Recheck", target)
    r_brand_new, _ = online.search(new, config)
    r_onl_new = union(r_domain, r_brand_new)
    trace.append({"step": "online", "engine": engine, "domain_query": pre.domain, "brand_query": new,
                  "results": len(r_onl_new)})
    if domain_checker(pre.domain, r_onl_new, r_offl):
        trace.append({"step": "DC", "match": True})
        return verdict(False, "DC", new)
    trace.append({"step": "DC", "match": False})
    found = target_brand_checker(new, r_onl_new, r_offl, config)
    trace.append({"step": "TBC", "found": found})
    return verdict(found, "TBC", new)
