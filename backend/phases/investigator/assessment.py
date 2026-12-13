from __future__ import annotations

import json
import re
from typing import Optional, Sequence

from common.config import Config
from common.runtime import drain_steps
from common.schema import (AnalysisResult, CaseAssessment, Check, EvidenceSummary, ToolRun, Location, Reason)
from common.schema import Finding, Severity
from common.textutils import norm_quote
from phases.investigator.tools.risk_detection.artifact import analyze_artifact, analyze_local
from phases.investigator.transfer import _case_vietqrs
from phases.investigator.tools.risk_detection.signals import KEYWORD_GUESSES
from phases.investigator.tools.risk_detection.transaction import detect_transaction
from phases.investigator.tools.risk_detection.payment import lookup_payment_and_price
from common.tools.scam_judge import judge_scams
from common.schema import TransactionFacts
from phases.extractor.main import CATEGORY_VI, RISKY_CATEGORIES, customer_numbers, fresh_nodes
from common.threat_feeds import normalize_phone
from common.schema import EmailArtifact, SourceType
from common.vietqr import format_vnd
from common.store.main import SessionStore


NOT_CHECKED = ["bank_account_reputation", "market_price", "reverse_image"]

_KEY_FACTS = ("product", "asking_price", "payment_method")
_FAMILY = {
    "TXN_OTP_REQUEST": "credential", "CONTENT_CREDENTIAL_REQUEST": "credential", "SCAM_BANK_OTP": "credential",
    "TXN_DEPOSIT_BEFORE_INSPECTION": "prepay", "TXN_AVOIDS_MEETING": "prepay", "SCAM_FAKE_RENTAL": "prepay",
    "TXN_LODGING_URGENT_DEPOSIT": "prepay", "TXN_SE_UNVERIFIED_UPFRONT": "prepay",
    "TXN_OFF_PLATFORM": "off_platform", "TXN_SE_CHANNEL_ISOLATION": "off_platform",
    "TXN_PRESSURE": "pressure", "CONTENT_URGENCY": "pressure",
    "TXN_SE_TIME_PRESSURE": "pressure", "TXN_SE_ARTIFICIAL_SCARCITY": "pressure",
}


def _evidence_result(store: SessionStore, session_id: str, att: dict, config: Config,
                     customer: set[str] | None = None, *, local_only: bool = False) -> Optional[AnalysisResult]:
    from phases.extractor.main import ingest_text, refresh_entities

    saved = store.get_result_json(session_id, att["artifact_id"])
    hit = AnalysisResult.model_validate_json(saved) if saved else None
    live_skipped = hit is not None and hit.analyzer_status.get("web_live") in ("degraded:WEB_LIVE_SKIPPED", "degraded:WEB_DNS_SKIPPED")
    raw = store.get_artifact_json(session_id, att["artifact_id"])
    page_links = att.get("kind") == "url" and bool(raw) and len(json.loads(raw).get("urls") or []) > 1
    needs_live = not local_only and config.assistant.allow_web_search
    reusable = hit is not None and not ((live_skipped or hit.local_only) and needs_live) and not page_links
    if reusable and att.get("kind") not in ("text", "image", "audio"):
        return hit
    if not local_only and att.get("kind") == "url" and "\n" not in (att.get("text") or "\n").strip():
        raw = _read_page(store, session_id, att, config) or raw
    if raw:
        artifact = refresh_entities(EmailArtifact.model_validate_json(raw))
    elif att.get("text"):
        artifact = ingest_text(att["text"], SourceType.CHAT)
    else:
        return hit
    if customer and artifact.source_type in (SourceType.CHAT, SourceType.AUDIO):
        sender = normalize_phone(artifact.sender_hint)
        artifact.phones = [p for p in artifact.phones if normalize_phone(p) not in customer or normalize_phone(p) == sender]
    if reusable and {i.value for i in hit.iocs if i.type == "phone"} == set(artifact.phones):
        return hit
    if att.get("kind") == "url":
        artifact.urls = artifact.urls[:1]
        if not local_only:
            store.set_evidence(session_id, att["artifact_id"], att.get("text") or "", artifact.model_dump_json())
    if local_only:
        return analyze_local(artifact, config)
    result = analyze_artifact(artifact, config)
    store.set_result_json(session_id, att["artifact_id"], result.model_dump_json())
    return result


def _read_page(
    store: SessionStore, session_id: str, att: dict, config: Config, *, reextract: bool = True
) -> Optional[str]:
    from common.tools.web_live import page_text
    from phases.extractor.main import evidence_text, ingest_text
    url = att["text"].strip()
    page = page_text(url, config)
    if not page:
        return None
    artifact = ingest_text(f"{url}\n{page}", SourceType.URL)
    artifact.artifact_id = att["artifact_id"]
    raw = artifact.model_dump_json()
    store.set_evidence(session_id, att["artifact_id"], evidence_text(artifact), raw)
    att["text"] = evidence_text(artifact)
    if reextract:
        _reextract(store, session_id, config, {att["artifact_id"]})
    return raw


def hydrate_unread_urls(store: SessionStore, session_id: str, config: Config) -> bool:
    if not config.assistant.allow_web_search:
        return False
    hydrated = False
    for att in store.get_attachments(session_id):
        if att.get("kind") == "url" and "\n" not in (att.get("text") or "\n").strip():
            if _read_page(store, session_id, att, config, reextract=False):
                hydrated = True
    return hydrated


def _reextract(store: SessionStore, session_id: str, config: Config, only: set[str]) -> None:
    from phases.extractor.main import extract_session
    from common.llm import LlmClient
    if not store.get_facts(session_id):
        return
    extract_session(store, session_id, LlmClient(config), config.assistant.model, only)


def _quotes(f: Finding) -> list[str]:
    ev = f.evidence or {}
    out = [q for q in (ev.get("matched_phrases") or []) if isinstance(q, str)]
    return out + ([ev["host"]] if isinstance(ev.get("host"), str) else [])


def _unique(locs: list[Location]) -> list[Location]:
    seen: set = set()
    return [x for x in locs if (k := (x.evidence_id, x.quote)) not in seen and not seen.add(k)]


def _reasons(findings: list[Finding], per_evidence: list[tuple[dict, Optional[AnalysisResult]]],
             probe_nodes: Sequence[dict] = ()) -> list[Reason]:
    files = {n["id"]: n["value"] for n in probe_nodes if n.get("id")}
    files.update({a["artifact_id"]: a.get("filename") for a, _ in per_evidence})
    where: dict[str, list[Location]] = {}
    for a, res in per_evidence:
        for f in (res.findings if res else []):
            qs = _quotes(f) or [None]
            notes = (f.evidence or {}).get("phrase_notes") or {}
            where.setdefault(f.id, []).extend(
                Location(evidence_id=a["artifact_id"], file=a.get("filename"), quote=q, note=notes.get(q)) for q in qs)
    for f in findings:
        for c in (f.evidence or {}).get("facts", []):
            where.setdefault(f.id, []).append(
                Location(evidence_id=c["source"], file=files.get(c["source"]), quote=c["quote"]))
    shown = sorted((f for f in findings if f.severity != "info"), key=_strength, reverse=True)
    return [Reason(finding_id=f.id, severity=f.severity, title=f.title, explanation=f.description,
                   advice=f.recommendation, where=_unique(where.get(f.id, [])))
            for f in shown]


_RANK = {"hit": 3, "no_match": 2, "ok": 2, "miss": 2, "tool_error": 1, "not_checked": 0}
_AGE = {"WEB_DOMAIN_YOUNG": "hit", "WEB_DOMAIN_AGE": "no_match",
        "WEB_RDAP_NODATA": "tool_error", "WEB_RDAP_NODATE": "tool_error"}


def _vision_detail(ev: dict) -> Optional[str]:
    if ev.get("status") != "ok":
        return None
    parts: list[str] = []
    if ev.get("condition_summary"):
        parts.append(str(ev["condition_summary"]))
    elif ev.get("item_detected"):
        parts.append(str(ev["item_detected"]))
    defects = [str(x) for x in (ev.get("visible_defects") or []) if x]
    if defects:
        parts.append(f"Nhược điểm: {', '.join(defects)}")
    missing = [str(x) for x in (ev.get("missing_angles") or []) if x]
    if missing:
        parts.append(f"Cần xin thêm góc: {', '.join(missing)}")
    flags = [str(x) for x in (ev.get("authenticity_flags") or []) if x]
    if flags:
        parts.append(f"Cảnh báo ảnh: {', '.join(flags)}")
    return " · ".join(parts) or None


def _checks(per_evidence: list[tuple[dict, Optional[AnalysisResult]]]) -> list[Check]:
    out: dict[tuple[str, str], Check] = {}
    areas: dict[str, str] = {}

    for att, res in per_evidence:
        if res is None:
            continue

        def put(c: Check) -> None:
            k = (c.target.lower(), c.check)
            seen = out[k].evidence_ids if k in out else []
            if k not in out or _RANK[c.status] > _RANK[out[k].status]:
                out[k] = c
            out[k].evidence_ids = seen + [att["artifact_id"]] if att["artifact_id"] not in seen else seen
        skipped = res.analyzer_status.get("web_live") == "degraded:WEB_LIVE_SKIPPED"
        for i in res.iocs:
            if i.type == "email":
                put(Check(target=i.value, kind="email", check="blacklist", status="not_checked"))
            elif i.type in ("phone", "domain"):
                status = ("tool_error" if i.reputation is None
                          else "no_match" if i.reputation in ("unknown", "clean") else "hit")
                put(Check(target=i.value, kind=i.type, check="blacklist", status=status))
                if i.type == "domain" and skipped:
                    put(Check(target=i.value, kind="domain", check="domain_age", status="not_checked"))
        for f in res.findings:
            ev = f.evidence or {}
            if f.id in _AGE:
                put(Check(target=ev["domain"], kind="domain", check="domain_age", status=_AGE[f.id],
                          detail=(ev.get("registered") or "")[:10] or None))
            elif f.id == "INTEL_WEB_SEARCH":
                put(Check(target=ev["target"], kind=ev["kind"], check="web_search", status=ev["status"],
                          detail=ev.get("detail")))
            elif f.id == "INTEL_REVERSE_IMAGE":
                put(Check(target=att.get("filename") or att["artifact_id"], kind="image", check="reverse_image",
                          status=ev["status"], detail=ev.get("detail")))
            elif f.id == "INTEL_PRODUCT_VISION":
                status = (
                    "hit"
                    if (ev.get("status") == "ok" and ev.get("authenticity_flags"))
                    else ev.get("status", "not_checked")
                )
                put(Check(
                    target=att.get("filename") or att["artifact_id"],
                    kind="image",
                    check="product_vision",
                    status=status,
                    detail=_vision_detail(ev) or ev.get("detail"),
                ))
            elif f.id == "INTEL_LIVE":
                for src, (status, detail) in ev["checks"].items():
                    put(Check(target=ev["domain"], kind="domain", check=src, status=status, detail=detail))
            elif f.id in ("URL_EXPANDED", "URL_EXPAND_FAILED"):
                put(Check(target=ev["link"], kind="link", check="expand", status=ev.get("status", "no_match"),
                          detail=ev.get("landing") or ev.get("error")))
            elif f.id == "INTEL_ADDRESS":
                put(Check(target=ev["target"], kind="address", check=ev["check"], status=ev["status"],
                          detail=ev.get("detail"), reviews=ev.get("reviews") or [], url=ev.get("url")))
                if ev.get("area"):
                    areas.setdefault(ev.get("code") or _area_key(ev["area"]), ev["area"])
            elif f.id == "WEB_FETCH_FAILED" and ev.get("probe") == "RDAP":
                put(Check(target=ev["target"], kind="domain", check="domain_age", status="tool_error",
                          detail=ev.get("error")))
    if sum(c.check == "geocode" and c.status == "ok" for c in out.values()) >= 2:
        out[("", "same_area")] = Check(target="Các địa chỉ trên", kind="address", check="same_area",
                  status="hit" if len(areas) > 1 else "ok", detail=" / ".join(areas.values()))
    return list(out.values())


def _product_hint(store: SessionStore, session_id: str, att: dict) -> bool:
    from phases.extractor.main import looks_like_product

    raw = store.get_artifact_json(session_id, att["artifact_id"]) if att.get("kind") == "image" else None
    if not raw:
        return False
    artifact = EmailArtifact.model_validate_json(raw)
    return not artifact.product_photo and looks_like_product(artifact)


def _facts_from(facts: Optional[TransactionFacts], eid: str) -> list[str]:
    if facts is None:
        return []
    keys = [k for k in _KEY_FACTS if getattr(facts, k) is not None and getattr(facts, k).source == eid]
    if any(f.source == eid for f in [facts.seller_name, *facts.seller_contacts] if f is not None):
        keys.append("seller_identity")
    return keys


def _tools(res: Optional[AnalysisResult]) -> list[ToolRun]:
    if res is None:
        return []
    out = []
    for name, status in res.analyzer_status.items():
        kind, _, detail = status.partition(":")
        found = [f.title for f in res.findings if f.analyzer == name and f.severity != Severity.INFO]
        out.append(ToolRun(name=name, status=kind, detail=detail or None, found=list(dict.fromkeys(found))))
    return out


def _area_key(area: str) -> str:
    return re.sub(r"^(thanh pho|tinh|tp\.?)\s+", "", norm_quote(area))


def _strength(f: Finding) -> tuple[int, float]:
    return Severity(f.severity).rank, float(f.confidence)


def _drop_overlaps(tagged: list[tuple[Finding, Optional[str]]]) -> list[Finding]:
    def spots(f: Finding, ev: Optional[str]) -> list[tuple[str, str]]:
        if ev is None:
            return [(c["source"], norm_quote(c["quote"])) for c in (f.evidence or {}).get("facts", [])]
        return [(ev, norm_quote(q)) for q in _quotes(f) if norm_quote(q)]

    order = sorted(tagged, key=lambda t: (t[1] is not None, t[0].id.startswith("TXN_SE_"),
                                          tuple(-x for x in _strength(t[0]))))
    kept: list[Finding] = []
    seen: dict[str, list[tuple[str, str]]] = {}
    for f, ev in order:
        fam, sp = _FAMILY.get(f.id), spots(f, ev)
        droppable = ev is not None or f.id.startswith("TXN_SE_")
        covered = fam and droppable and sp and all(
            any(e == e2 and (q in q2 or q2 in q) for e2, q2 in seen.get(fam, [])) for e, q in sp)
        if covered:
            continue
        kept.append(f)
        if fam:
            seen.setdefault(fam, []).extend(sp)
    return kept


def _dedupe(findings: list[Finding]) -> list[Finding]:
    best: dict[str, Finding] = {}
    for f in findings:
        if f.id not in best or _strength(f) > _strength(best[f.id]):
            best[f.id] = f
    return list(best.values())


def _case_product_visions(store: SessionStore, session_id: str, atts: list[dict]) -> list[dict]:
    out: list[dict] = []
    for a in atts:
        raw = store.get_artifact_json(session_id, a["artifact_id"])
        if not raw:
            continue
        try:
            art = EmailArtifact.model_validate_json(raw)
        except Exception:  # noqa: BLE001
            continue
        vis = getattr(art, "product_vision", None)
        if isinstance(vis, dict) and vis.get("status") == "ok":
            item = dict(vis)
            item["_source"] = a["artifact_id"]
            item["_file"] = a.get("filename")
            out.append(item)
    return out


def _vietqr_checks(vietqrs: list[dict], findings: list[Finding]) -> list[Check]:
    hit = any(f.id in ("TXN_VIETQR_AMOUNT_MISMATCH", "TXN_VIETQR_ACCOUNT_MISMATCH") for f in findings)
    out: list[Check] = []
    for q in vietqrs:
        bank = q.get("bank_name") or q.get("bank_bin") or "Ngân hàng"
        stk = q.get("account_number") or "?"
        parts = []
        if q.get("receiver_name"):
            parts.append(f"Chủ TK: {q['receiver_name']}")
        if q.get("amount_vnd") is not None:
            parts.append(f"Số tiền: {format_vnd(q['amount_vnd'])}")
        if q.get("purpose"):
            parts.append(f"Nội dung: {q['purpose']}")
        if q.get("crc_valid") is False:
            parts.append("CRC không hợp lệ")
        out.append(Check(
            target=f"{bank} · {stk}",
            kind="vietqr",
            check="vietqr",
            status="hit" if hit else "ok",
            detail=" | ".join(parts) or None,
            evidence_ids=[q["_source"]] if q.get("_source") else [],
        ))
    return out


def _channel_checks(facts: Optional[TransactionFacts], findings: list[Finding]) -> list[Check]:
    if facts is None or facts.channel_profile is None:
        return []
    ch = facts.channel_profile
    low = next((f for f in findings if f.id == "CHANNEL_LOW_TRUST"), None)
    target = (ch.name.value if ch.name else None) or ch.channel_kind
    eids: list[str] = []
    for f in [ch.name, ch.members_count, ch.posts_per_day, ch.created_or_active_since, *ch.badges]:
        if f is not None and f.source and f.source not in eids:
            eids.append(f.source)
    detail = "; ".join(low.evidence.get("reasons", [])) if low else "chưa thấy dấu hiệu bất thường"
    return [Check(
        target=target,
        kind="channel",
        check="channel_trust",
        status="hit" if low else "ok",
        detail=detail,
        evidence_ids=eids,
    )]


def assess_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    return drain_steps(assess_steps(store, session_id, config))


def _keyword_guesses(tagged: list, read_by_llm: set) -> list:
    out = []
    for f, aid in tagged:
        if f.id not in KEYWORD_GUESSES:
            out.append((f, aid))
        elif aid not in read_by_llm:
            sev = Severity.MEDIUM.value if Severity(f.severity).rank > Severity.MEDIUM.rank else f.severity
            out.append((f.model_copy(update={
                "severity": sev,
                "description": f"{f.description} (Đoán theo từ khoá, AI chưa đọc ngữ cảnh bằng chứng này.)",
            }), aid))
    return out


def local_assessment(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    """Use existing evidence and offline rules for verification and highlights."""
    return drain_steps(assess_steps(store, session_id, config, local_only=True))


def assess_steps(store: SessionStore, session_id: str, config: Config, *, local_only: bool = False):
    yield "detect"
    atts = store.get_attachments(session_id)
    versions = store.get_facts(session_id)
    customer = customer_numbers(TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None)
    per_evidence = [(a, _evidence_result(store, session_id, a, config, customer, local_only=local_only)) for a in atts]
    vietqrs = _case_vietqrs(store, session_id, atts)
    product_visions = _case_product_visions(store, session_id, atts)
    versions = store.get_facts(session_id)
    facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
    per_checks = _checks(per_evidence)
    tagged = _keyword_guesses(
        [(f, a["artifact_id"]) for a, res in per_evidence if res for f in res.findings],
        set(facts.based_on) if facts and facts.scam_model else set(),
    )
    if facts is not None:
        tagged += [
            (f, None)
            for f in detect_transaction(
                facts,
                evidence={a["artifact_id"]: a["text"] for a in atts if a.get("text")},
                vietqrs=vietqrs,
                checks=per_checks,
                product_visions=product_visions,
            )
        ]
    bank_checks, price_checks = [], []
    if not local_only:
        yield "lookup"
        live, bank_checks, price_checks = lookup_payment_and_price(facts, vietqrs, config)
        tagged.extend((f, None) for f in live)
    probe_nodes = fresh_nodes(store, session_id) or []
    linked = exploration_finding(probe_nodes)
    if linked:
        tagged.append((linked, None))
    yield "rules"
    findings = _dedupe(_drop_overlaps(tagged))
    if any(f.id == "IMAGE_VISUAL_MISMATCH" for f in findings):
        mismatch_sources = {
            loc.get("source")
            for f in findings
            if f.id == "IMAGE_VISUAL_MISMATCH"
            for loc in (f.evidence or {}).get("facts", [])
            if loc.get("source")
        }
        vision_checks = [c for c in per_checks if c.check == "product_vision"]
        matched = [
            c for c in vision_checks if any(eid in mismatch_sources for eid in c.evidence_ids)
        ]
        for c in (matched or vision_checks):
            c.status = "hit"
    checks = (
        per_checks
        + _vietqr_checks(vietqrs, findings)
        + bank_checks
        + price_checks
        + _channel_checks(facts, findings)
        + exploration_checks(probe_nodes)
    )

    evidence_ids = {a["artifact_id"] for a in atts if a.get("text")}
    stale = facts is not None and set(facts.based_on) != evidence_ids
    missing = ["facts_not_extracted"] if facts is None else [k for k in _KEY_FACTS if getattr(facts, k) is None]
    if facts is not None and not (facts.seller_name or facts.seller_contacts):
        missing.append("seller_identity")

    return CaseAssessment(
        session_id=session_id,
        reasons=_reasons(findings, per_evidence, probe_nodes),
        evidence=[EvidenceSummary(evidence_id=a["artifact_id"], file=a.get("filename"), kind=a.get("kind"),
                                  tools=_tools(res),
                                  facts=_facts_from(facts, a["artifact_id"]),
                                  product_hint=_product_hint(store, session_id, a)) for a, res in per_evidence],
        facts_version=versions[-1]["version"] if versions else None, facts_stale=stale,
        missing=missing, not_checked=[c for c in NOT_CHECKED if c not in {k.check for k in checks if k.status in ("hit", "no_match", "ok", "miss")}],
        checks=checks,
    )


def _ensure_judged(store: SessionStore, session_id: str, config: Config) -> None:
    from phases.extractor.main import session_evidence
    versions = store.get_facts(session_id)
    if not versions:
        return
    facts = TransactionFacts.model_validate(versions[-1]["facts"])
    if facts.scam_model:
        return
    signals, model = judge_scams(session_evidence(store, session_id), config)
    if model:
        facts.scam_signals, facts.scam_model = signals, model
        store.add_facts(session_id, facts.model_dump_json())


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
        id="LINKED_CONTENT_RISK", analyzer="explore",
        severity=Severity.HIGH if severe else Severity.MEDIUM,
        title=f"{len(hits)} trang hoặc ảnh liên kết có dấu hiệu rủi ro",
        description="Hệ thống đã lần theo các link và ảnh người bán đưa (và link, ảnh bên trong chúng). "
                    "Các mục sau có dấu hiệu đáng ngờ: "
                    + " | ".join(f"{n['value'][:80]}: {_label(n)}" for n in hits[:5]),
        evidence={"items": [{"value": n["value"], "depth": n["depth"], "label": _label(n)} for n in hits]},
        confidence=0.7,
        recommendation="Xem bước 'Điều tra sâu' trong workflow để biết từng trang và ảnh đã kiểm tra trước khi chuyển tiền.",
    )
