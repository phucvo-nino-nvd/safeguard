from __future__ import annotations

import re
from typing import Optional

from pydantic import ValidationError

from common import config as settings
from common.textutils import fold_vi, norm_quote
from common.threat_feeds import normalize_phone
from phases.extractor.context import EXTRACT_PROMPT
from common.tools.scam_judge import judge_scams
from phases.extractor.explore import CATEGORY_VI, RISKY_CATEGORIES, explore_case, fresh_nodes
from phases.extractor.preprocess.parser import parse_bytes
from phases.extractor.preprocess.intake import (evidence_text, extract_entities, ingest_image, ingest_text, ingest_url, looks_like_product,
                                    refresh_entities)
from common.schema import (
    ChannelProfile,
    ExtractedFacts,
    Fact,
    ManipulationCue,
    TransactionFacts,
)


_FENCE_TAG = re.compile(r"</?\s*evidence", re.I)


def is_grounded(fact, evidence: dict[str, str]) -> bool:
    text = evidence.get(fact.source)
    return bool(text and fact.quote.strip() and norm_quote(fact.quote) in norm_quote(text))


def fence_evidence(evidence: dict[str, str]) -> str:
    return "\n\n".join(
        f'<evidence id="{eid}">\n{_FENCE_TAG.sub("[evidence", text or "")}\n</evidence>'
        for eid, text in evidence.items()
    )


_MILLION = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:trieu|tr|cu)(?![a-z])(\d{1,3})?(?!\d)")
_THOUSAND = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:nghin|ngan|k)(?![a-z])")
_PLAIN = re.compile(r"(?<![\d.,])(\d{1,3}(?:[.,]\d{3})+|\d{4,})(?![\d.,]\d)")
_FINANCING = re.compile(r"\b(?:tra\s+gop|gop|ho\s+so|bao\s+duyet|bao\s+no\s+xau|no\s+xau|duyet\s+vay)\b")


_CHANNEL_SCALARS = ("name", "members_count", "posts_per_day", "created_or_active_since")


def _ground_channel(
    ch: ChannelProfile,
    evidence: dict[str, str],
    ungrounded: Optional[list[str]] = None,
) -> Optional[ChannelProfile]:
    dropped = False
    updates: dict = {}
    for field in _CHANNEL_SCALARS:
        f = getattr(ch, field)
        if f is not None and not is_grounded(f, evidence):
            updates[field] = None
            dropped = True
        else:
            updates[field] = f
    kept_badges = [b for b in ch.badges if is_grounded(b, evidence)]
    if len(kept_badges) < len(ch.badges):
        dropped = True
    updates["badges"] = kept_badges
    if dropped and ungrounded is not None:
        ungrounded.append("channel_profile")
    if not any(updates[k] for k in _CHANNEL_SCALARS) and not kept_badges:
        return None
    return ChannelProfile(channel_kind=ch.channel_kind, **updates)


def _merge_channel(
    cur: Optional[ChannelProfile],
    old: Optional[ChannelProfile],
    evidence: dict[str, str],
) -> Optional[ChannelProfile]:
    if old is None:
        return cur
    old_g = _ground_channel(old, evidence)
    if old_g is None:
        return cur
    if cur is None:
        return old_g
    merged: dict = {
        "channel_kind": cur.channel_kind if cur.channel_kind != "other" else old_g.channel_kind,
    }
    for field in _CHANNEL_SCALARS:
        merged[field] = getattr(cur, field) or getattr(old_g, field)
    seen = {norm_quote(b.quote) for b in cur.badges}
    merged["badges"] = list(cur.badges) + [b for b in old_g.badges if norm_quote(b.quote) not in seen]
    return ChannelProfile(**merged)


def extract(evidence: dict[str, str], client, model: Optional[str] = None,
            previous: Optional[TransactionFacts] = None, *, fresh: Optional[set[str]] = None,
            max_tokens: int = 4000) -> TransactionFacts:
    use_model = model if (model and not isinstance(model, bool)) else None
    res = client.chat(
        [{"role": "system", "content": EXTRACT_PROMPT}, {"role": "user", "content": fence_evidence({k: v for k, v in evidence.items() if k in fresh} if fresh else evidence)}],
        json_schema=ExtractedFacts.model_json_schema(),
        model=use_model,
        max_tokens=max_tokens,
    )
    if res.error:
        raise ValueError(f"LLM call failed: {res.error}")
    try:
        raw = ExtractedFacts.model_validate_json(_json_body(res.content))
    except ValidationError as exc:
        raise ValueError(f"LLM reply does not match the schema ({exc.error_count()} errors)") from exc

    kept: dict = {}
    ungrounded: list[str] = []
    for name in ExtractedFacts.model_fields:
        val = getattr(raw, name)
        if name == "deal_type":
            kept[name] = val
        elif name == "channel_profile":
            kept[name] = _ground_channel(val, evidence, ungrounded) if val is not None else None
        elif name == "manipulation_cues":
            kept[name] = [c for c in val if _from_counterparty(c, evidence)]
            if len(kept[name]) < len(val):
                ungrounded.append(name)
        elif isinstance(val, list):
            kept[name] = [f for f in val if is_grounded(f, evidence)]
            if len(kept[name]) < len(val):
                ungrounded.append(name)
        elif val is not None:
            kept[name] = val if is_grounded(val, evidence) else None
            if kept[name] is None:
                ungrounded.append(name)

    if previous is not None:
        for name in ExtractedFacts.model_fields:
            old = getattr(previous, name)
            if name == "deal_type":
                if kept.get("deal_type", "other") == "other" and old != "other":
                    kept["deal_type"] = old
            elif name == "channel_profile":
                kept[name] = _merge_channel(kept.get(name), old, evidence)
            elif name == "manipulation_cues":
                seen = {(c.technique, norm_quote(c.quote)) for c in kept[name]}
                for c in old:
                    k = (c.technique, norm_quote(c.quote))
                    if _from_counterparty(c, evidence) and k not in seen:
                        seen.add(k)
                        kept[name].append(c)
            elif isinstance(old, list):
                seen = {norm_quote(f.quote) for f in kept[name]}
                kept[name] += [f for f in old if is_grounded(f, evidence) and norm_quote(f.quote) not in seen]
            elif old is not None and kept.get(name) is None and is_grounded(old, evidence):
                kept[name] = old

    for name in ("seller_requests", "seller_claims", "seller_contacts"):
        original = kept[name]
        kept[name] = [f for f in original if _from_counterparty(f, evidence)]
        if len(kept[name]) < len(original) and name not in ungrounded:
            ungrounded.append(name)

    contacts = kept["customer_phones"]
    kept["customer_phones"] = [f for f in contacts if _customer_phone(f)]
    if len(contacts) != len(kept["customer_phones"]) and "customer_phones" not in ungrounded:
        ungrounded.append("customer_phones")
    known = {normalize_phone(f.value) for f in kept["customer_phones"]}
    for source, text in evidence.items():
        for line in text.splitlines():
            if not line.lstrip().lower().startswith("[right]") or not _OWN_PHONE.search(norm_quote(line)):
                continue
            phones = extract_entities(line)["phones"]
            if len(phones) == 1 and normalize_phone(phones[0]) not in known:
                fact = Fact(value=phones[0], source=source, quote=line.strip())
                if _customer_phone(fact):
                    kept["customer_phones"].append(fact)
                    known.add(normalize_phone(fact.value))

    acct = kept.get("bank_account_number")
    if acct is not None:
        digits = account_digits(acct.quote)
        if digits:
            acct.value = digits
        else:
            kept["bank_account_number"] = None
            ungrounded.append("bank_account_number")

    deposit = kept.get("deposit")
    if deposit is not None and _FINANCING.search(fold_vi(deposit.quote)[0].lower()):
        kept["deposit"] = None
        if norm_quote(deposit.quote) not in {norm_quote(f.quote) for f in kept["seller_requests"]}:
            kept["seller_requests"].append(deposit)

    if kept.get("asking_price") is None:
        kept["asking_price"] = _price_by_rule(evidence)
    if kept.get("deposit") is None:
        kept["deposit"] = _deposit_from_requests(kept["seller_requests"])
    if kept.get("deposit") is not None:
        has_in_person = any(
            _IN_PERSON_CLAIM.search(fold_vi(f"{f.value} {f.quote}")[0].lower())
            for f in (
                kept.get("payment_method"),
                kept.get("deposit_reason"),
                *kept["seller_requests"],
                *kept["seller_claims"],
            )
            if f is not None
        )
        if not has_in_person and (claim := _in_person_claim_by_rule(evidence)):
            if norm_quote(claim.quote) not in {norm_quote(f.quote) for f in kept["seller_claims"]}:
                kept["seller_claims"].append(claim)
    if kept.get("deal_type", "other") == "other":
        kept["deal_type"] = _infer_deal_type(evidence, kept)
    if kept.get("seller_verification_response") is None:
        kept["seller_verification_response"] = _verification_response_by_rule(evidence)
    price, deposit = kept.get("asking_price"), kept.get("deposit")
    return TransactionFacts(
        **kept,
        asking_price_vnd=parse_vnd(price.quote) if price else None,
        deposit_vnd=parse_vnd(deposit.quote) if deposit else None,
        based_on=list(evidence),
        ungrounded=ungrounded,
        model=model,
    )


_AMOUNT = r"\d+(?:[.,]\d+)*\s*(?:trieu|tr|k|nghin|vnd|d)\d*\b"
_PRICE_RULES = (re.compile(rf"(?m)^[ \t]*\d{{1,3}}(?:[.,]\d{{3}}){{2,3}}[ \t]*(?:vnd|d)\b"),
                re.compile(rf"\b(?:gia ban|gia|za|price)[ \t]*[:=-]?[ \t]*{_AMOUNT}"))
_DEPOSIT_REQ = re.compile(
    r"\b(?:(?:dat|tien)\s+coc|coc(?:\s+(?:truoc|trc|giu))?|chuyen\s+(?:khoan\s+|tien\s+)?(?:truoc|trc)|ck\s+(?:truoc|trc))\b"
)


def _deposit_from_requests(requests: list[Fact]) -> Optional[Fact]:
    for r in requests:
        folded = fold_vi(f"{r.value} {r.quote}")[0].lower()
        if _FINANCING.search(folded):
            continue
        if _DEPOSIT_REQ.search(folded) and (amt := parse_vnd(r.quote)) and amt > 0:
            return r
    return None


def _price_by_rule(evidence: dict[str, str]) -> Optional[Fact]:
    for rx in _PRICE_RULES:
        for eid, text in evidence.items():
            text = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("[right]"))
            folded, nfc = fold_vi(text)
            if m := rx.search(folded.lower()):
                quote = nfc[m.start():m.end()].strip()
                return Fact(value=quote, source=eid, quote=quote)
    return None


_SIDE_TAG = re.compile(r"^\s*\[(?:left|center)\]\s*", re.IGNORECASE)
_DEAL_LODGING = re.compile(
    r"\b(?:khach\s+san|homestay|resort|villa|dat\s+phong|book\s+phong|nhan\s+phong|check[-\s]?in|phong\s+1\s+dem|phong\s+doi|phong\s+deluxe|le\s+tan)\b"
)
_DEAL_RENTAL = re.compile(
    r"\b(?:phong\s+tro|thue\s+(?:tro|can\s+ho|chung\s+cu|nha\s+nguyen\s+can)|tien\s+phong\s+hang\s+thang|hop\s+dong\s+thue)\b"
)
_DEAL_ELECTRONICS = re.compile(
    r"\b(?:thinkpad|macbook|laptop|iphone|ipad|samsung|xiaomi|may\s+anh|canon|sony|fujifilm|airpods|apple\s+watch|rtx|gpu|pc\s+gaming)\b"
)


def _seller_text(text: str) -> str:
    return "\n".join(
        _SIDE_TAG.sub("", ln)
        for ln in (text or "").splitlines()
        if not ln.lstrip().lower().startswith("[right]")
    )


def _from_counterparty(cue: ManipulationCue | Fact, evidence: dict[str, str]) -> bool:
    text = evidence.get(cue.source)
    raw_q = (cue.quote or "").strip()
    if not text or not raw_q or raw_q.lstrip().lower().startswith("[right]"):
        return False
    q = _SIDE_TAG.sub("", raw_q)
    return bool(q) and norm_quote(q) in norm_quote(_seller_text(text))


def _infer_deal_type(evidence: dict[str, str], kept: dict) -> str:
    parts: list[str] = []
    prod = kept.get("product")
    if prod is not None:
        parts.extend([prod.value, prod.quote])
    for text in evidence.values():
        parts.append(_seller_text(text))
    folded = fold_vi(" ".join(p for p in parts if p))[0].lower()
    if _DEAL_LODGING.search(folded):
        return "lodging"
    if _DEAL_RENTAL.search(folded):
        return "rental"
    if _DEAL_ELECTRONICS.search(folded):
        return "electronics"
    return "other"


_IN_PERSON_CLAIM = re.compile(
    r"\b(?:(?:qua|den|ghe|ra|toi)\s+(?:shop|cua\s+hang|tiem)\s+(?:xem|check|test|lay|kiem\s+tra)"
    r"(?:\s+(?:may|hang)(?:\s+(?:truc\s+tiep|thoai\s+mai|tai\s+cho))?)?|"
    r"(?:xem|kiem\s+tra)\s+(?:may|hang)\s+truc\s+tiep|gap\s+truc\s+tiep)\b"
)
_IN_PERSON_NEG = re.compile(r"\b(?:khong|ko|chua|k)\s+(?:cho\s+|duoc\s+|the\s+)?$")


def _in_person_claim_by_rule(evidence: dict[str, str]) -> Optional[Fact]:
    for eid, text in evidence.items():
        folded, nfc = fold_vi(_seller_text(text))
        low = folded.lower()
        for m in _IN_PERSON_CLAIM.finditer(low):
            if _IN_PERSON_NEG.search(low[max(0, m.start() - 32):m.start()]):
                continue
            quote = nfc[m.start():m.end()].strip()
            return Fact(value=quote, source=eid, quote=quote)
    return None


_VERIF_EVASION_RULE = re.compile(
    r"\b(?:khong\s+tin\s+thi\s+thoi|khoi\s+mua|dung\s+hoi\s+nhieu|hoi\s+lam\s+gi\s+nhieu|"
    r"khong\s+quay\s+(?:video|clip|duoc)|khong\s+goi\s+video|khong\s+chup\s+them|"
    r"khong\s+cho\s+xem|tu\s+choi\s+(?:quay|goi|xem|kiem|test|check)|"
    r"camera\s+hong|cam\s+hong|block|khong\s+ranh\s+(?:quay|chup|goi|tiep|lam))\b"
)


def _verification_response_by_rule(evidence: dict[str, str]) -> Optional[Fact]:
    for eid, text in evidence.items():
        folded, nfc = fold_vi(_seller_text(text))
        if m := _VERIF_EVASION_RULE.search(folded.lower()):
            quote = nfc[m.start():m.end()].strip()
            return Fact(value=quote, source=eid, quote=quote)
    return None


def parse_vnd(text: str) -> Optional[int]:
    s = fold_vi(text or "")[0].lower()
    if m := _MILLION.search(s):
        frac = float("0." + m.group(2)) if m.group(2) else 0.0
        return round((float(m.group(1).replace(",", ".")) + frac) * 1_000_000)
    if m := _THOUSAND.search(s):
        return round(float(m.group(1).replace(",", ".")) * 1_000)
    if m := _PLAIN.search(s):
        return int(re.sub(r"[.,]", "", m.group(1)))
    return None


_OWN_PHONE = re.compile(r"^\[right\] (?:sdt|so(?: dien thoai| thue bao)?) (?:cua )?(?:toi|minh)(?: la)?\s*[:*-]*\s*\+?\d")


def _customer_phone(f: Fact) -> bool:
    value = normalize_phone(f.value)
    return (not value.startswith(("1800", "1900")) and bool(re.search(r"[^\W\d_]", f.quote))
            and value not in account_numbers(f.quote)
            and any(normalize_phone(p) == value for p in extract_entities(f.quote)["phones"]))


def customer_numbers(facts: TransactionFacts | None) -> set[str]:
    if not facts:
        return set()
    customer = {normalize_phone(f.value) for f in facts.customer_phones if _customer_phone(f)}
    other = {normalize_phone(p) for f in facts.seller_contacts for p in extract_entities(f.value)["phones"]}
    return customer - other


_ACCOUNT = re.compile(
    r"\b(?:(?:stk|(?:so )?tai khoan|so tk|account_number)(?: nhan(?: tien)?| cua (?:toi|minh|em|anh|chi))?(?: la)?|"
    r"chuyen (?:tien|khoan) (?:vao|den|toi)(?: so)?)\b"
    r"[ \t:.*#=-]*(?:\n[ \t]*)?(?:(?!(?:otp|pin|sdt|hotline|ma)\b)[a-z]{2,20}[ \t:.-]+)?"
    r"(\d(?:[ .-]?\d){5,18})(?!\d)"
)


def account_numbers(text: str) -> set[str]:
    return {re.sub(r"\D", "", m[1]) for m in _ACCOUNT.finditer(fold_vi(text)[0].lower())}


def account_digits(text: str) -> Optional[str]:
    accounts = account_numbers(text)
    return accounts.pop() if len(accounts) == 1 else None


def _json_body(content: str) -> str:
    start, end = content.find("{"), content.rfind("}")
    return content[start:end + 1] if start != -1 and end > start else content


def _node_header(node: dict) -> str:
    what = "Trang" if node["kind"] == "url" else "Ảnh"
    via = f"mở từ {node['parent']}" if node.get("parent") else f"link trong bằng chứng {node['root']}"
    return f"[{what} {node['value']} — {via}]"


def session_evidence(store, session_id: str) -> dict[str, str]:
    evidence = {a["artifact_id"]: a["text"] for a in store.get_attachments(session_id) if a["text"]}
    for node in fresh_nodes(store, session_id) or []:
        # A pasted URL may have been unreadable at intake but readable during exploration.
        if node.get("in_evidence") and "\n" in evidence.get(node["root"], "").strip():
            continue
        if node.get("text") and node.get("id"):
            evidence[node["id"]] = f"{_node_header(node)}\n{node['text']}"
    return evidence


def extract_session(store, session_id: str, client, model: Optional[str], only: Optional[set[str]] = None) -> dict:
    if fresh_nodes(store, session_id) is None:
        explore_case(store, session_id, settings.effective())
    versions = store.get_facts(session_id)
    previous = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
    evidence = session_evidence(store, session_id)
    fresh = only or (set(evidence) - set(previous.based_on) if previous else None)
    facts = extract(evidence, client, model=model, previous=previous, fresh=fresh)
    facts.scam_signals, facts.scam_model = judge_scams(evidence, settings.effective())
    saved = store.add_facts(session_id, facts.model_dump_json())
    return {**saved, "facts": facts}
