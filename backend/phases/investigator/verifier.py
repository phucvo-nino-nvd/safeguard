from __future__ import annotations

import json
import re
from typing import Any, Sequence
from urllib.parse import urlsplit

from langchain_core.messages import AIMessage, AnyMessage, ToolMessage

from common.domains import registered_domain
from common.schema import Fact
from common.threat_feeds import normalize_phone
from common.tools.bank_account import mentions_number
from phases.extractor.main import account_numbers, is_grounded


VERDICTS = ("LOW_RISK", "VERIFICATION_REQUIRED", "SUSPICIOUS", "HIGH_RISK")
HIT_TOOLS = {"phish_agent", "check_url_reputation", "lookup_threat_intel", "check_bank_account"}
CHECK_TOOLS = {"bank_account_reputation": "check_bank_account", "safe_browsing": "check_url_reputation",
               "urlhaus": "check_url_reputation", "virustotal": "check_url_reputation"}
SKIP_IF_CHECKED = {"bank_account_reputation", "blacklist", "expand"}


def _checked_reasons(verdict: dict, evidence: dict[str, str], lookups: dict[str, str]) -> list[dict]:
    known = {**evidence, **lookups}
    reasons = []
    for r in verdict.get("reasons") or []:
        source, quote = r.get("evidence_id", ""), r.get("quote", "").strip()
        # Recover a mistyped ID only from a unique literal passage, never a paraphrase.
        if source not in known and len(quote.split()) >= 3:
            matches = [key for key, text in known.items() if quote in text]
            if len(matches) == 1:
                source = matches[0]
        grounded = is_grounded(Fact(value="-", source=source, quote=quote), known)
        reasons.append({"text": r.get("text", ""), "quote": quote, "evidence_id": source,
                        "grounded": grounded, "source": "lookup" if source in lookups else "case"})
    return reasons


def verify(verdict: dict, evidence: dict[str, str], rule_findings: list[dict],
           tool_results: list[tuple[str, dict]], lookups: dict[str, str] | None = None) -> dict:
    v = verdict.get("verdict") if verdict.get("verdict") in VERDICTS else "VERIFICATION_REQUIRED"
    floors: list[str] = []
    reasons = _checked_reasons(verdict, evidence, lookups or {})
    dropped = sum(not r["grounded"] for r in reasons)
    if dropped:
        floors.append(f"dropped {dropped} ungrounded reason(s)")

    def raise_to(target: str, why: str) -> None:
        nonlocal v
        new_v = max(v, target, key=VERDICTS.index)
        if new_v != v:
            floors.append(f"{why}: {v} -> {new_v}")
            v = new_v

    if dropped == len(reasons) and v in ("HIGH_RISK", "SUSPICIOUS"):
        floors.append(f"no grounded reason: {v} -> VERIFICATION_REQUIRED")
        v = "VERIFICATION_REQUIRED"
    for f in rule_findings:
        if f["severity"] == "critical":
            raise_to("HIGH_RISK", f"critical rule {f['id']}")
    for name, res in tool_results:
        if name in HIT_TOOLS and res.get("status") == "hit":
            safe_browsing = (res.get("sources") or {}).get("safe_browsing") if name == "check_url_reputation" else None
            if safe_browsing and safe_browsing.get("status") == "hit":
                raise_to("HIGH_RISK", "critical rule INTEL_SAFE_BROWSING")
            else:
                raise_to("SUSPICIOUS", f"tool hit {name}")
    if not any((t or "").strip() for t in evidence.values()):
        raise_to("VERIFICATION_REQUIRED", "no evidence text")

    return {"verdict": v, "reasons": reasons, "floors_applied": floors,
            "rule_findings": [f["id"] for f in rule_findings]}


def direct_results(messages: list[AnyMessage], evidence: dict[str, str],
                   customer: list[str]) -> list[tuple[dict, dict, list[str]]]:
    # A link found on a secondary page cannot by itself force a warning on the case.
    calls = {c["id"]: c for m in messages if isinstance(m, AIMessage) for c in m.tool_calls
             if c["name"] in HIT_TOOLS | {"expand_short_link", "check_market_price"}}
    out = []
    for m in messages:
        if not isinstance(m, ToolMessage) or m.tool_call_id not in calls:
            continue
        call = calls[m.tool_call_id]
        ids = [eid for eid, text in evidence.items() if _has_target(call, text, customer) or _same_url(call, text)]
        if not ids:
            continue
        try:
            result = json.loads(m.content)
        except (TypeError, ValueError):
            continue
        if isinstance(result, dict):
            out.append((call, result, ids))
    return out


def _call_key(call: dict) -> tuple[str, str]:
    args = {k: (_url_form(v.strip()) or v.strip()) if k == "url" and isinstance(v, str)
            else " ".join(v.split()).lower() if isinstance(v, str) else v for k, v in call["args"].items()}
    return call["name"], json.dumps(args, sort_keys=True, ensure_ascii=False)


def _account_target(value: str) -> str:
    return re.sub(r"\D", "", value.rsplit("·", 1)[-1])


def _target_key(kind: str, value: Any) -> str:
    value = str(value or "").strip()
    if kind == "bank_account":
        value = _account_target(value)
    elif kind == "phone":
        value = normalize_phone(value)
    elif kind == "domain":
        value = value.lower().rstrip(".")
    else:
        form = _url_form(value)
        value = "|".join(form) if form and form[1] else value.rstrip("/")
    return f"{kind}|{value}"


def _call_target(call: dict) -> str | None:
    args = call["args"]
    if call["name"] == "check_bank_account":
        return _target_key("bank_account", args.get("account_number"))
    if call["name"] == "lookup_threat_intel" and args.get("kind") in ("bank_account", "phone", "domain"):
        return _target_key(args["kind"], args.get("value"))
    if call["name"] == "phish_agent":
        return _target_key("phish_agent", args.get("url"))
    if call["name"] == "expand_short_link":
        return _target_key("link", args.get("url"))
    return None


def _has_target(call: dict, sources: str, customer: Sequence[str] = ()) -> bool:
    name, args = call["name"], call["args"]
    if name == "web_search":
        query = str(args.get("query") or "")
        return not any(mentions_number(query, p.lstrip("+")) or
                       (p.startswith("0") and mentions_number(query, "84" + p[1:])) for p in customer)
    if name == "check_market_price":
        product = str(args.get("product") or "").strip()
        return bool(product) and product.casefold() in sources.casefold()
    if name in {"phish_agent", "check_url_reputation", "fetch_page", "expand_short_link"}:
        url = str(args.get("url") or "").strip()
        return url.startswith(("https://", "http://")) and url in {
            match.rstrip(".,;:!?)") for match in re.findall(r"""https?://[^\s<>"']+""", sources)
        }
    if name == "parse_vietqr":
        payload = str(args.get("payload") or "").strip()
        return payload.startswith(("000201", "2|99|")) and payload in sources
    if name == "check_bank_account" or (name == "lookup_threat_intel" and args.get("kind") in ("phone", "bank_account")):
        raw = args.get("account_number") if name == "check_bank_account" else args.get("value")
        digits = re.sub(r"\D", "", str(raw or ""))
        if name == "check_bank_account" or args.get("kind") == "bank_account":
            return digits in account_numbers(sources)
        return normalize_phone(str(raw or "")) not in customer and len(digits) >= 6 and mentions_number(sources, digits)
    if name == "check_official_domain":
        target = args.get("domain_or_url")
    elif name == "lookup_threat_intel" and args.get("kind") in ("url", "domain"):
        target = args.get("value")
    else:
        return True
    value = re.sub(r"^https?://", "", str(target or "").strip(), flags=re.I).rstrip("/")
    if "." not in value.split("/", 1)[0] or re.search(r"\s", value):
        return False
    return bool(re.search(r"(?<![\w.@/-])(?:https?://)?" + re.escape(value) + r"(?![\w@-]|\.\w)", sources, re.I))


def _url_form(url: str) -> tuple | None:
    try:
        s = urlsplit(url)
    except ValueError:
        return None
    return s.scheme.lower(), s.netloc.lower().rstrip("."), s.path or "/", s.query, s.fragment


def _same_url(call: dict, sources: str) -> bool:
    if call["name"] not in {"phish_agent", "check_url_reputation", "fetch_page", "expand_short_link"}:
        return False
    url = str(call["args"].get("url") or "").strip()
    form = _url_form(url)
    if (not form or form[0] not in ("http", "https") or "@" in form[1]
            or not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+", urlsplit(url).hostname or "")):
        return False
    if form in {_url_form(m.rstrip(".,;:!?)")) for m in re.findall(r"""https?://[^\s<>"']+""", sources)}:
        return True
    words = (w.strip("([<\"'").rstrip(".,;:!?)]>\"'") for w in sources.split())
    return any("://" not in w and _url_form(f"{form[0]}://{w}") == form for w in words)


def _parent_domain(call: dict, sources: str) -> bool:
    name, args = call["name"], call["args"]
    if name == "check_official_domain":
        target = args.get("domain_or_url")
    elif name == "lookup_threat_intel" and args.get("kind") in ("url", "domain"):
        target = args.get("value")
    else:
        return False
    value = re.sub(r"^https?://", "", str(target or "").strip(), flags=re.I).rstrip("/").lower()
    hosts = re.findall(r"(?<![\w.@-])((?:[a-z0-9-]+\.)+[a-z0-9-]+)", sources, re.I)
    return "." in value and "/" not in value and any(
        h.lower().endswith("." + value) and registered_domain(h) == value for h in hosts)


def _may_call(call: dict, sources: str, customer: Sequence[str] = ()) -> bool:
    return _has_target(call, sources, customer) or _same_url(call, sources) or _parent_domain(call, sources)
