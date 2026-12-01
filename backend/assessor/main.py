"""Assessor: fold findings into one auditable verdict + run the full static chain.

Ported from ``scop3/scoring/risk_engine.py`` (RiskEngine) and the second half of
``scop3/pipeline.py`` (``analyze_artifact``: intake artifact -> detectors -> score -> IOCs).
Original RiskEngine notes:
Explainable risk scoring: many findings -> one auditable 0-100 verdict.

The analyst needs a number *and* the "why". Two design choices deliver that:

- **Noisy-OR combination.** Each finding is treated as an independent piece of evidence with
  a probability-like weight ``p = severity_points * confidence * category_weight / 100``.
  The overall risk is ``1 - Π(1 - p_i)``. This is bounded to [0, 1], monotonic (more evidence
  never lowers the score), and has natural diminishing returns — ten weak signals don't
  masquerade as one catastrophic one, and a single ``critical`` still dominates.

- **Additive attribution.** The final score is decomposed back onto the categories by their
  marginal contribution (score minus the score you'd get with that category removed), then
  renormalised to sum to the total. That yields the "top contributing factors" a report can
  show without hand-waving.

An optional data-driven score can be reported *alongside* (never instead of) the rules score.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from math import prod
from pathlib import Path
from typing import Optional, Union

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response

from common.runtime import TTLCache, intel_version
from common.threat_feeds import ThreatIntelStore
from core.config import ROOT, Config
from core.logging import get_logger
from assessor.copilot import build_verification_kit
from assessor.explore import (PROBE_VERSION, based_on, exploration_checks, exploration_finding,
                              explore_case, is_exploration_fresh)
from assessor.report import CSP, render_report
from assessor.schema import (AnalysisResult, CaseAssessment, Check, CaseVerdict, EvidenceSummary, ToolRun, Location, Reason,
                             SignalContribution, TransferGate, Verdict)
from detectors.schema import AuthorshipResult, Category, Finding, Severity
from core import settings_store
from core.textutils import defang, fold_vi
from detectors.main import detect, detect_transaction, is_safe_payment_fact
from detectors.market_price import check_market_price
from extractor.schema import TransactionFacts
from intake.parser import parse_bytes, parse_file
from intake.schema import EmailArtifact, SourceType
from intake.vietqr import format_vietqr_line, format_vnd
from investigator.websearch import web_search
from store.main import RESULT_VERSION, SessionStore, get_artifact, open_session_store, remember

log = get_logger("risk_engine")
router = APIRouter(tags=["assessor"])

# Single source of truth for the optional trained-model location (writer in
# eval/benchmark.py and reader here must agree, regardless of CWD).
MODEL_PATH = Path(__file__).resolve().parent.parent / "eval" / "model.joblib"
_LIVE_LOOKUP_TIMEOUT = 8.0

# ponytail: verifiers for these are not wired yet; replace with their real NO_MATCH /
# NOT_CHECKED / TOOL_ERROR statuses when they are.
NOT_CHECKED = ["bank_account_reputation", "market_price", "reverse_image"]

_KEY_FACTS = ("product", "asking_price", "payment_method")
_SUMMARY = {
    CaseVerdict.HIGH_RISK: "Rủi ro cao: dừng giao dịch, không chuyển tiền hay gửi mã OTP.",
    CaseVerdict.SUSPICIOUS: "Có dấu hiệu đáng ngờ: chỉ trả tiền sau khi đã kiểm tra hàng tận tay.",
    CaseVerdict.VERIFICATION_REQUIRED: "Chưa đủ thông tin để đánh giá: thiếu dữ kiện không có nghĩa là an toàn.",
    CaseVerdict.LOW_RISK: "Chưa thấy dấu hiệu rủi ro và bạn được kiểm tra hàng trước khi trả tiền. "
                          "Vẫn kiểm tra kỹ máy khi nhận.",
}

# Generic analyzer findings that describe the same KIND of signal as a transaction rule (or as each
# other). Only within a family, and only on the same words, is a finding a duplicate.
_FAMILY = {
    "TXN_OTP_REQUEST": "credential", "CONTENT_CREDENTIAL_REQUEST": "credential", "SCAM_BANK_OTP": "credential",
    "TXN_DEPOSIT_BEFORE_INSPECTION": "prepay", "TXN_AVOIDS_MEETING": "prepay", "SCAM_FAKE_RENTAL": "prepay",
    "TXN_LODGING_URGENT_DEPOSIT": "prepay", "TXN_SE_UNVERIFIED_UPFRONT": "prepay",
    "TXN_OFF_PLATFORM": "off_platform", "TXN_SE_CHANNEL_ISOLATION": "off_platform",
    "TXN_PRESSURE": "pressure", "CONTENT_URGENCY": "pressure",
    "TXN_SE_TIME_PRESSURE": "pressure", "TXN_SE_ARTIFICIAL_SCARCITY": "pressure",
}


class RiskEngine:
    def __init__(self, config: Config):
        self.config = config
        self.sev_points = config.scoring.severity_points
        self.weights = config.scoring.weights

    # -- per-finding probability-like weight ---------------------------------
    def _finding_p(self, f: Finding) -> float:
        points = float(self.sev_points.get(f.severity, 0.0))
        weight = float(self.weights.get(self._cat_value(f.category), 1.0))
        p = points * float(f.confidence) * weight / 100.0
        return max(0.0, min(0.99, p))

    @staticmethod
    def _cat_value(category) -> str:
        return category.value if isinstance(category, Category) else category

    @staticmethod
    def _noisy_or(ps: list[float]) -> float:
        return 1.0 - prod((1.0 - p) for p in ps) if ps else 0.0

    def score(
        self,
        findings: list[Finding],
        *,
        artifact: Optional[EmailArtifact] = None,
        authorship: Optional[AuthorshipResult] = None,
        analyzer_status: Optional[dict[str, str]] = None,
        ml_score: Optional[float] = None,
    ) -> AnalysisResult:
        per_finding = {id(f): self._finding_p(f) for f in findings}
        final_score = round(100.0 * self._noisy_or(list(per_finding.values())), 1)

        # Group by category for attribution.
        by_cat: dict[str, list[Finding]] = {}
        for f in findings:
            by_cat.setdefault(self._cat_value(f.category), []).append(f)

        contributions: list[SignalContribution] = []
        marginals: dict[str, float] = {}
        for cat in by_cat:
            others = [per_finding[id(f)] for f in findings if self._cat_value(f.category) != cat]
            score_without = 100.0 * self._noisy_or(others)
            marginals[cat] = max(0.0, final_score - score_without)

        marginal_sum = sum(marginals.values()) or 1.0
        for cat, cat_findings in by_cat.items():
            cat_raw = 100.0 * self._noisy_or([per_finding[id(f)] for f in cat_findings])
            contribution = round(final_score * marginals[cat] / marginal_sum, 1)
            top = max(cat_findings, key=self._finding_p)
            contributions.append(
                SignalContribution(
                    signal=cat,
                    category=cat,  # type: ignore[arg-type]
                    raw_score=round(cat_raw, 1),
                    weight=float(self.weights.get(cat, 1.0)),
                    contribution=contribution,
                    detail=f"{len(cat_findings)} finding(s); strongest: {top.title}",
                    finding_ids=[f.id for f in cat_findings],
                )
            )
        contributions.sort(key=lambda c: c.contribution, reverse=True)

        verdict = self._verdict(final_score)
        return AnalysisResult(
            artifact_ref=artifact.artifact_id if artifact else "unknown",
            created_at=datetime.now(timezone.utc),
            findings=list(findings),
            score=final_score,
            verdict=verdict,
            contributions=contributions,
            authorship=authorship,
            summary=self._summary(final_score, verdict, contributions, findings),
            analyzer_status=analyzer_status or {},
            ml_score=ml_score,
        )

    def _verdict(self, score: float) -> Verdict:
        if score >= self.config.scoring.likely_phishing_threshold:
            return Verdict.LIKELY_PHISHING
        if score >= self.config.scoring.suspicious_threshold:
            return Verdict.SUSPICIOUS
        return Verdict.BENIGN

    def _summary(
        self,
        score: float,
        verdict: Verdict,
        contributions: list[SignalContribution],
        findings: list[Finding],
    ) -> str:
        n_high = sum(1 for f in findings if f.severity in ("high", "critical"))
        top = contributions[0].signal if contributions else "none"
        return (
            f"Verdict: {verdict.value.replace('_', ' ')} (score {score}/100). "
            f"{n_high} high/critical finding(s). "
            f"Primary driver: {top}."
        )


def feature_vector(findings: list[Finding], config: Config) -> dict[str, float]:
    """Flat features for the OPTIONAL ML classifier (trained in eval/benchmark.py).

    Deliberately simple and interpretable: per-category max severity rank + finding count.
    Reported *alongside* the rules score, never replacing it.
    """
    feats: dict[str, float] = {}
    for c in (c.value for c in Category):
        cat_findings = [f for f in findings if f.category == c]
        max_rank = max((Severity(f.severity).rank for f in cat_findings), default=0)
        feats[f"{c}_count"] = float(len(cat_findings))
        feats[f"{c}_maxsev"] = float(max_rank)
    return feats


# --------------------------------------------------------------------------- #
# Full static chain (was scop3/pipeline.py)
# --------------------------------------------------------------------------- #
def analyze_artifact(artifact: EmailArtifact, config: Optional[Config] = None) -> AnalysisResult:
    """Run every enabled analyzer over an artifact and fold the findings into a verdict."""
    config = config or settings_store.effective()
    findings, status, authorship = detect(artifact, config)

    ml_score = None
    if config.scoring.enable_ml:
        ml_score = _optional_ml_score(findings, config, status)

    result = RiskEngine(config).score(
        findings, artifact=artifact, authorship=authorship,
        analyzer_status=status, ml_score=ml_score,
    )
    result.source_type = artifact.source_type
    result.iocs = _extract_iocs(artifact, findings)
    log.info("analyzed %s [%s] -> %s (%.1f)", artifact.artifact_id, result.source_type,
             result.verdict, result.score)
    return result


def analyze_file(
    path: Union[str, Path], config: Optional[Config] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_file(path)
    return artifact, analyze_artifact(artifact, config)


def analyze_bytes(
    raw: bytes, config: Optional[Config] = None, source_path: Optional[str] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_bytes(raw, source_path=source_path)
    return artifact, analyze_artifact(artifact, config)


def _extract_iocs(artifact: EmailArtifact, findings: list[Finding]):
    """Collect residual IOCs, annotated with the reputation threat_intel recorded (None = not looked up)."""
    from detectors.iocs import extract_iocs

    seen = next((f.evidence.get("reputation") for f in findings if f.id == "INTEL_LOOKUPS"), None)
    return extract_iocs(artifact, seen)


def _optional_ml_score(findings, config: Config, status: dict) -> Optional[float]:
    """Load a persisted sklearn model (trained by eval/benchmark.py) if present.

    Reported *alongside* the rules score, never instead of it. Absent model -> None.
    """
    if not MODEL_PATH.is_file():
        status["ml"] = "skipped:no trained model"
        return None
    try:
        import joblib  # type: ignore

        bundle = joblib.load(MODEL_PATH)
        model, feat_names = bundle["model"], bundle["features"]
        feats = feature_vector(findings, config)
        x = [[feats.get(name, 0.0) for name in feat_names]]
        proba = float(model.predict_proba(x)[0][1]) * 100.0
        status["ml"] = "ok"
        return round(proba, 1)
    except Exception as exc:  # noqa: BLE001
        status["ml"] = f"error:{type(exc).__name__}"
        return None


# --------------------------------------------------------------------------- #
# Case-level assessment (a session = one purchase)
# --------------------------------------------------------------------------- #
_ERR_CASE_CACHE = TTLCache(max_size=128, ttl_seconds=60.0)
_EVIDENCE_INTEL_VER: "OrderedDict[tuple[str, str], str]" = OrderedDict()
_EVIDENCE_INTEL_LOCK = threading.Lock()
_EVIDENCE_INTEL_MAX = 4096


def record_evidence_intel(session_id: str, artifact_id: str, config: Config) -> None:
    """Record the ThreatIntel version associated with a cached evidence result."""
    ver = intel_version(config.threat_intel.db_path)
    key = (session_id, artifact_id)
    with _EVIDENCE_INTEL_LOCK:
        _EVIDENCE_INTEL_VER[key] = ver
        _EVIDENCE_INTEL_VER.move_to_end(key)
        while len(_EVIDENCE_INTEL_VER) > _EVIDENCE_INTEL_MAX:
            _EVIDENCE_INTEL_VER.popitem(last=False)


def _evidence_intel_stale(session_id: str, artifact_id: str, hit_res: AnalysisResult, config: Config) -> bool:
    cur_intel = intel_version(config.threat_intel.db_path)
    key = (session_id, artifact_id)
    with _EVIDENCE_INTEL_LOCK:
        recorded = _EVIDENCE_INTEL_VER.get(key)
    if recorded is not None:
        return recorded != cur_intel
    p = Path(config.threat_intel.db_path)
    if not p.is_absolute():
        p = ROOT / p
    try:
        if p.is_file() and hit_res.created_at and p.stat().st_mtime > hit_res.created_at.timestamp():
            return True
    except OSError:
        pass
    record_evidence_intel(session_id, artifact_id, config)
    return False


_NET_OFF_ANALYZERS = {"web_live", "url_analyzer", "threat_intel"}
_ATT_ANALYZERS = frozenset({"attachment_analyzer", "attachment"})
_CONSUMED_RESULTS = threading.local()


def _record_consumed(aid: str, result_obj_or_json: Union[str, AnalysisResult]) -> None:
    cmap = getattr(_CONSUMED_RESULTS, "map", None)
    if cmap is not None:
        raw_json = (
            result_obj_or_json
            if isinstance(result_obj_or_json, str)
            else result_obj_or_json.model_dump_json()
        )
        cmap[aid] = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()


def _evidence_result(store: SessionStore, session_id: str, att: dict, config: Config) -> Optional[AnalysisResult]:
    """Per-evidence analysis: cached upload-time result, else re-run on the stored structured artifact
    (links from QR codes, OCR meta...), else — for rows stored before that existed — on the text."""
    from intake.main import ingest_text, refresh_entities  # local: intake.main imports this module

    hit = get_artifact(att["artifact_id"], session_id)
    saved_sql: Optional[str] = None
    if hit is None and (saved := store.get_result_json(session_id, att["artifact_id"])):
        saved_sql = saved
        hit = (None, AnalysisResult.model_validate_json(saved))
    net_on = config.assistant.allow_network or config.web_live.allow_network
    live_skipped = hit is not None and hit[1].analyzer_status.get("web_live") in (
        "degraded:WEB_LIVE_SKIPPED",
        "degraded:WEB_DNS_SKIPPED",
    )
    stale_offline = hit is not None and any(
        v == "not_checked"
        or v in ("skipped:network_off", "skipped:threat_intel_offline")
        or (k in _NET_OFF_ANALYZERS and v.startswith("degraded:"))
        for k, v in hit[1].analyzer_status.items()
    )
    intel_stale = hit is not None and _evidence_intel_stale(session_id, att["artifact_id"], hit[1], config)
    if hit is not None and not intel_stale and not (net_on and (live_skipped or stale_offline)):
        if getattr(_CONSUMED_RESULTS, "map", None) is not None:
            if saved_sql is not None:
                _record_consumed(att["artifact_id"], saved_sql)
            else:
                saved_now = store.get_result_json(session_id, att["artifact_id"])
                _record_consumed(att["artifact_id"], saved_now if saved_now is not None else hit[1])
        return hit[1]
    prev_result = hit[1] if hit is not None else None
    raw = store.get_artifact_json(session_id, att["artifact_id"])
    if att.get("kind") == "url" and "\n" not in (att.get("text") or "\n").strip():
        raw = _read_page(store, session_id, att, config) or raw
    if raw:
        artifact = refresh_entities(EmailArtifact.model_validate_json(raw))
    elif att.get("text"):
        artifact = ingest_text(att["text"], SourceType.CHAT)
    else:
        return None
    result = analyze_artifact(artifact, config)
    stripped_atts = [
        a for a in (artifact.attachments or [])
        if getattr(a, "size", 0) > 0 and not getattr(a, "data", None)
    ]
    if prev_result is not None and stripped_atts:
        prev_att_findings = [f for f in prev_result.findings if f.analyzer in _ATT_ANALYZERS]
        if prev_att_findings:
            merged_findings = [f for f in result.findings if f.analyzer not in _ATT_ANALYZERS] + prev_att_findings
            merged_status = dict(result.analyzer_status)
            for k in _ATT_ANALYZERS:
                if k in prev_result.analyzer_status:
                    merged_status[k] = prev_result.analyzer_status[k]
            rescored = RiskEngine(config).score(
                merged_findings,
                artifact=artifact,
                authorship=result.authorship,
                analyzer_status=merged_status,
                ml_score=result.ml_score,
            )
            rescored.source_type = result.source_type
            rescored.iocs = _extract_iocs(artifact, merged_findings)
            result = rescored
    remember(artifact, result, session_id)
    dumped = result.model_dump_json()
    store.set_result_json(session_id, att["artifact_id"], dumped)
    _record_consumed(att["artifact_id"], dumped)
    record_evidence_intel(session_id, att["artifact_id"], config)
    return result


def _read_page(
    store: SessionStore, session_id: str, att: dict, config: Config, *, reextract: bool = True
) -> Optional[str]:
    from detectors.analyzers.web_live import page_text
    from intake.main import evidence_text, ingest_text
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
        _reextract(store, session_id, config)
    return raw


def hydrate_unread_urls(store: SessionStore, session_id: str, config: Config) -> bool:
    """Fetch page text for any bare URL attachments so extraction only runs once."""
    if not (config.assistant.allow_network or config.web_live.allow_network):
        return False
    hydrated = False
    for att in store.get_attachments(session_id):
        if att.get("kind") == "url" and "\n" not in (att.get("text") or "\n").strip():
            if _read_page(store, session_id, att, config, reextract=False):
                hydrated = True
    return hydrated


def _reextract(store: SessionStore, session_id: str, config: Config) -> None:
    from extractor.main import extract_session
    from investigator.client import make_client
    if not store.get_facts(session_id):
        return
    try:
        model = (
            (config.assistant.extract_model or config.assistant.model)
            if config.assistant.backend in ("openrouter", "openai")
            else config.assistant.model
        )
        extract_session(store, session_id, make_client(config), model)
    except Exception as exc:  # noqa: BLE001
        log.debug("re-extract after page read failed: %s", exc)


def _quotes(f: Finding) -> list[str]:
    """The words an analyzer matched (phrases, the suspicious host), to point at in the evidence."""
    ev = f.evidence or {}
    out = [q for q in (ev.get("matched_phrases") or []) if isinstance(q, str)]
    return out + ([ev["host"]] if isinstance(ev.get("host"), str) else [])


def _unique(locs: list[Location]) -> list[Location]:
    seen: set = set()
    return [x for x in locs if (k := (x.evidence_id, x.quote)) not in seen and not seen.add(k)]


def _reasons(findings: list[Finding], per_evidence: list[tuple[dict, Optional[AnalysisResult]]],
             engine: RiskEngine) -> list[Reason]:
    files = {a["artifact_id"]: a.get("filename") for a, _ in per_evidence}
    where: dict[str, list[Location]] = {}
    for a, res in per_evidence:
        for f in (res.findings if res else []):
            qs = _quotes(f) or [None]
            notes = (f.evidence or {}).get("phrase_notes") or {}
            where.setdefault(f.id, []).extend(
                Location(evidence_id=a["artifact_id"], file=a.get("filename"), quote=q, note=notes.get(q)) for q in qs)
    for f in findings:  # transaction rules cite their facts' source + quote
        for c in (f.evidence or {}).get("facts", []):
            where.setdefault(f.id, []).append(
                Location(evidence_id=c["source"], file=files.get(c["source"]), quote=c["quote"]))
    shown = sorted((f for f in findings if f.severity != "info"),
                   key=lambda f: (Severity(f.severity).rank, engine._finding_p(f)), reverse=True)
    return [Reason(finding_id=f.id, severity=f.severity, title=f.title, explanation=f.description,
                   advice=f.recommendation, where=_unique(where.get(f.id, [])))
            for f in shown]


_RANK = {"hit": 3, "no_match": 2, "ok": 2, "miss": 2, "tool_error": 1, "not_checked": 0}
_AGE = {"WEB_DOMAIN_YOUNG": "hit", "WEB_DOMAIN_AGE": "no_match",
        "WEB_RDAP_NODATA": "tool_error", "WEB_RDAP_NODATE": "tool_error"}


def _vision_detail(ev: dict) -> Optional[str]:
    """Summarize AI Vision condition, visible defects, missing angles, and authenticity flags."""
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
    from intake.main import looks_like_product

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


def _norm(s: str) -> str:
    return " ".join(fold_vi(s or "")[0].lower().split())


def _area_key(area: str) -> str:
    return re.sub(r"^(thanh pho|tinh|tp\.?)\s+", "", _norm(area))


def _drop_overlaps(tagged: list[tuple[Finding, Optional[str]]], engine: RiskEngine) -> list[Finding]:
    """Drop a generic finding when ALL the words it matched, in its evidence, already sit inside a
    quote of a transaction finding or a stronger generic finding of the SAME family.

    ``tagged`` = (finding, evidence_id) for per-evidence findings, (finding, None) for transaction
    ones. Transaction findings are never dropped: one seller sentence can carry two different
    signals ("cọc trước …, kẻo người khác mua"), which word overlap alone would wrongly merge.
    """
    def spots(f: Finding, ev: Optional[str]) -> list[tuple[str, str]]:
        if ev is None:
            return [(c["source"], _norm(c["quote"])) for c in (f.evidence or {}).get("facts", [])]
        return [(ev, _norm(q)) for q in _quotes(f) if _norm(q)]

    order = sorted(tagged, key=lambda t: (t[1] is not None, t[0].id.startswith("TXN_SE_"), -engine._finding_p(t[0])))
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


def _dedupe(findings: list[Finding], engine: RiskEngine) -> list[Finding]:
    """Same cue on several screenshots of one chat is one signal, not several (noisy-OR would stack it)."""
    best: dict[str, Finding] = {}
    for f in findings:
        if f.id not in best or engine._finding_p(f) > engine._finding_p(best[f.id]):
            best[f.id] = f
    return list(best.values())


def _case_vietqrs(store: SessionStore, session_id: str, atts: list[dict]) -> list[dict]:
    """Collect decoded VietQR payloads from stored artifacts, attaching _source and _quote."""
    out: list[dict] = []
    for a in atts:
        raw = store.get_artifact_json(session_id, a["artifact_id"])
        if not raw:
            continue
        try:
            art = EmailArtifact.model_validate_json(raw)
        except Exception:  # noqa: BLE001
            continue
        for q in art.vietqr:
            item = dict(q)
            item["_source"] = a["artifact_id"]
            item["_quote"] = format_vietqr_line(q)
            out.append(item)
    return out


def _case_product_visions(store: SessionStore, session_id: str, atts: list[dict]) -> list[dict]:
    """Collect stored AI Vision product inspection reports (status=='ok') with provenance."""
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
    """Emit one Check(kind='vietqr', check='vietqr') per decoded VietQR."""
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


_SCAM_WORDS = re.compile(r"lừa|lua dao|scam|cảnh báo|canh bao|bóc phốt|boc phot|tố cáo|to cao", re.IGNORECASE)
_SELF_WARN = re.compile(
    r"cảnh\s*báo\s*giả\s*mạo|chính\s*chủ\s*(?:chỉ|duy\s*nhất)|không\s*dùng\s*stk\s*khác",
    re.IGNORECASE,
)


def _mentions_account(text: str, digits: str) -> bool:
    if not text or not digits:
        return False
    norm = re.sub(r"(?<=\d)[ .\-]+(?=\d)", "", text)
    clauses = [c for c in re.split(r"[.!?\n;]+", norm) if c.strip()]
    acct_rx = re.compile(rf"(?<!\d){re.escape(digits)}(?!\d)")
    has_non_self_scam = any(
        not _SELF_WARN.search(c) and _SCAM_WORDS.search(c)
        for c in clauses
    )
    for c in clauses:
        if _SELF_WARN.search(c):
            continue
        if acct_rx.search(c) and (_SCAM_WORDS.search(c) or has_non_self_scam):
            return True
    return False


def _bank_account_reputation(
    facts: Optional[TransactionFacts],
    vietqrs: list[dict],
    config: Config,
) -> tuple[list[Finding], list[Check]]:
    """Two-tier reputation check for receiving bank accounts (offline SQLite -> optional web search)."""
    accounts: dict[str, dict] = {}

    def register(raw_acct: Optional[str], bank_name: Optional[str], eid: Optional[str], quote: Optional[str]) -> None:
        digits = re.sub(r"\D", "", raw_acct or "")
        if len(digits) < 6:
            return
        entry = accounts.setdefault(digits, {"bank_name": None, "evidence_ids": [], "cite": None})
        if bank_name and not entry["bank_name"]:
            entry["bank_name"] = bank_name
        if eid and eid not in entry["evidence_ids"]:
            entry["evidence_ids"].append(eid)
        if entry["cite"] is None and eid:
            entry["cite"] = {"value": digits, "source": eid, "quote": quote or digits}

    if facts and facts.bank_account_number:
        register(
            facts.bank_account_number.value,
            facts.bank_name.value if facts.bank_name else None,
            facts.bank_account_number.source,
            facts.bank_account_number.quote,
        )
    for q in vietqrs:
        register(
            str(q.get("account_number") or ""),
            q.get("bank_name") or q.get("bank_bin"),
            q.get("_source"),
            q.get("_quote") or format_vietqr_line(q),
        )
    if not accounts:
        return [], []

    findings: list[Finding] = []
    checks: list[Check] = []

    store = ThreatIntelStore(config)
    db_ok = True
    tier1: dict[str, dict] = {}
    try:
        store.connect()
        for digits, info in accounts.items():
            tier1[digits] = store.lookup_bank_account(digits, bank=info["bank_name"])
    except Exception:  # noqa: BLE001
        db_ok = False
    finally:
        store.close()

    for digits, info in accounts.items():
        bank_name = info["bank_name"]
        display_stk = f"{bank_name} · {digits}" if bank_name else digits
        eids = info["evidence_ids"]
        cite = [info["cite"]] if info["cite"] else []

        rep = tier1.get(digits)
        if rep and rep["reputation"] == "malicious":
            findings.append(Finding(
                id="INTEL_MALICIOUS_BANK_ACCOUNT",
                analyzer="threat_intel",
                category=Category.INTEL,
                severity=Severity.HIGH,
                title=f"Số tài khoản '{display_stk}' nằm trong danh sách lừa đảo",
                description=f"Số tài khoản {display_stk} khớp danh sách cảnh báo lừa đảo nội bộ ({rep['detail']}).",
                evidence={
                    "account_number": digits,
                    "bank_name": bank_name,
                    "sources": rep["sources"],
                    **({"facts": cite} if cite else {}),
                },
                confidence=0.85,
                recommendation="Dừng chuyển tiền ngay; tài khoản nhận đã bị báo cáo liên quan tới lừa đảo.",
                tags=["intel", "reputation", "bank_account"],
            ))
            checks.append(Check(
                target=display_stk,
                kind="bank_account",
                check="bank_account_reputation",
                status="hit",
                detail=rep.get("detail") or f"listed in: {', '.join(rep['sources'])}",
                evidence_ids=eids,
            ))
            continue

        if config.assistant.allow_network and config.assistant.allow_web_search:
            queries = [f"{digits} lừa đảo", f"{digits} checkscam OR bóc phốt"]
            with ThreadPoolExecutor(max_workers=2) as pool:
                batches = list(pool.map(lambda q: web_search(q, config), queries))
            seen_urls: set[str] = set()
            hits: list[dict] = []
            for batch in batches:
                for r in batch:
                    if _mentions_account(f"{r.get('title', '')} {r.get('snippet', '')}", digits):
                        key = r.get("url") or r.get("title") or ""
                        if key not in seen_urls:
                            seen_urls.add(key)
                            hits.append(r)
            if hits:
                findings.append(Finding(
                    id="INTEL_BANK_ACCOUNT_WEB_REPORT",
                    analyzer="threat_intel",
                    category=Category.INTEL,
                    severity=Severity.MEDIUM,
                    title=f"Có trang web nhắc số tài khoản {display_stk} kèm cảnh báo lừa đảo",
                    description=(
                        f"Tìm thấy {len(hits)} kết quả web nhắc tới STK {digits} kèm từ khoá lừa đảo/cảnh báo. "
                        "Đây là lời kể chưa xác minh từ cộng đồng."
                    ),
                    evidence={
                        "account_number": digits,
                        "bank_name": bank_name,
                        "results": [{"title": r.get("title", ""), "url": defang(r.get("url", ""))} for r in hits[:3]],
                        **({"facts": cite} if cite else {}),
                    },
                    confidence=0.45,
                    recommendation="Đọc kỹ các bài tố cáo và chỉ giao dịch COD đồng kiểm hoặc gặp trực tiếp.",
                    tags=["intel", "online", "bank_account", "web-search"],
                ))
                checks.append(Check(
                    target=display_stk,
                    kind="bank_account",
                    check="bank_account_reputation",
                    status="hit",
                    detail=f"{len(hits)} trang web nhắc kèm cảnh báo lừa đảo",
                    url=hits[0].get("url") or None,
                    evidence_ids=eids,
                ))
            else:
                checks.append(Check(
                    target=display_stk,
                    kind="bank_account",
                    check="bank_account_reputation",
                    status="no_match" if db_ok else "tool_error",
                    detail=None if db_ok else "lỗi tra cứu dữ liệu nội bộ",
                    evidence_ids=eids,
                ))
        else:
            checks.append(Check(
                target=display_stk,
                kind="bank_account",
                check="bank_account_reputation",
                status="no_match" if db_ok else "tool_error",
                detail="không có trong danh sách nội bộ (chưa tìm web)" if db_ok else "lỗi tra cứu dữ liệu nội bộ",
                evidence_ids=eids,
            ))

    return findings, checks


def _channel_checks(facts: Optional[TransactionFacts], findings: list[Finding]) -> list[Check]:
    """Emit Check(kind='channel', check='channel_trust') when channel metadata was extracted."""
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


def _transfer_gate(
    verdict: CaseVerdict,
    findings: list[Finding],
    facts: Optional[TransactionFacts],
    vietqrs: list[dict],
) -> Optional[TransferGate]:
    """Build the pre-transfer decision gate when payment/deposit/STK/VietQR signals exist."""
    txn_triggers = {
        "TXN_DEPOSIT_BEFORE_INSPECTION",
        "TXN_HIGH_DEPOSIT_RATIO",
        "TXN_VIETQR_AMOUNT_MISMATCH",
        "TXN_VIETQR_ACCOUNT_MISMATCH",
        "TXN_OTP_REQUEST",
        "INTEL_MALICIOUS_BANK_ACCOUNT",
        "TXN_LODGING_PERSONAL_ACCOUNT",
        "TXN_LODGING_URGENT_DEPOSIT",
        "TXN_EVADES_VERIFICATION",
    }
    has_signal = (
        bool(vietqrs)
        or bool(facts and (facts.bank_account_number or facts.deposit or facts.deposit_vnd))
        or any(f.id in txn_triggers for f in findings)
    )
    if not has_signal:
        return None

    has_qr_amt_mismatch = any(f.id == "TXN_VIETQR_AMOUNT_MISMATCH" for f in findings)
    has_malicious_bank = any(f.id == "INTEL_MALICIOUS_BANK_ACCOUNT" for f in findings)
    if verdict == CaseVerdict.HIGH_RISK or has_qr_amt_mismatch or has_malicious_bank:
        action = "stop"
        title = "DỪNG CHUYỂN TIỀN"
        detail = (
            "Phát hiện dấu hiệu rủi ro cao, tài khoản nhận nằm trong danh sách lừa đảo, hoặc sai lệch số tiền trên mã VietQR. "
            "Tuyệt đối không chuyển khoản, không đặt cọc và không gửi mã OTP."
        )
    elif verdict in (CaseVerdict.SUSPICIOUS, CaseVerdict.VERIFICATION_REQUIRED):
        action = "caution"
        title = "KHÔNG CHUYỂN TRƯỚC — CHỈ COD ĐỒNG KIỂM HOẶC GẶP TRỰC TIẾP"
        detail = (
            "Chưa đủ cơ sở an toàn để chuyển tiền trước. Hãy hẹn gặp trực tiếp kiểm tra hàng "
            "hoặc yêu cầu giao hàng COD cho phép đồng kiểm trước khi thanh toán."
        )
    else:
        action = "verify_and_cap"
        title = "CHỈ CHUYỂN KHI ĐÃ XÁC MINH ĐỦ THÔNG TIN"
        detail = (
            "Đối chiếu kỹ tên chủ tài khoản, số tiền và kiểm tra tình trạng máy thực tế "
            "trước khi xác nhận thanh toán."
        )

    bank_name = (
        (facts.bank_name.value if facts and facts.bank_name else None)
        or next((q.get("bank_name") for q in vietqrs if q.get("bank_name")), None)
    )
    account_number = (
        (facts.bank_account_number.value if facts and facts.bank_account_number else None)
        or next((q.get("account_number") for q in vietqrs if q.get("account_number")), None)
    )
    account_holder = (
        (facts.account_holder.value if facts and facts.account_holder else None)
        or next((q.get("receiver_name") for q in vietqrs if q.get("receiver_name")), None)
    )
    amount_vnd = (facts.deposit_vnd or facts.asking_price_vnd) if facts else None
    qr_amount_vnd = next((q.get("amount_vnd") for q in vietqrs if q.get("amount_vnd") is not None), None)
    purpose = next((q.get("purpose") for q in vietqrs if q.get("purpose")), None)

    return TransferGate(
        action=action,
        title=title,
        detail=detail,
        bank_name=bank_name,
        account_number=account_number,
        account_holder=account_holder,
        amount_vnd=amount_vnd,
        qr_amount_vnd=qr_amount_vnd,
        purpose=purpose,
    )


def _timeout_bank_checks(facts: Optional[TransactionFacts], vietqrs: list[dict]) -> list[Check]:
    accounts: dict[str, Optional[str]] = {}
    if facts and facts.bank_account_number:
        digits = re.sub(r"\D", "", facts.bank_account_number.value or "")
        if len(digits) >= 6:
            accounts[digits] = facts.bank_name.value if facts.bank_name else None
    for q in vietqrs:
        digits = re.sub(r"\D", "", str(q.get("account_number") or ""))
        if len(digits) >= 6:
            bname = q.get("bank_name") or q.get("bank_bin")
            if digits not in accounts:
                accounts[digits] = bname
            elif bname and not accounts[digits]:
                accounts[digits] = bname
    return [
        Check(
            target=f"{bank_name} · {digits}" if bank_name else digits,
            kind="bank_account",
            check="bank_account_reputation",
            status="tool_error",
            detail="quá thời gian chờ (8s)",
        )
        for digits, bank_name in accounts.items()
    ]


def assess_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    """Fold every piece of evidence + the latest extracted facts into one case verdict.

    Deterministic, no LLM call: it reads what the evidence upload and /extract stored.
    """
    atts = store.get_attachments(session_id)
    engine = RiskEngine(config)
    per_evidence = [(a, _evidence_result(store, session_id, a, config)) for a in atts]
    vietqrs = _case_vietqrs(store, session_id, atts)
    product_visions = _case_product_visions(store, session_id, atts)
    versions = store.get_facts(session_id)
    facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
    per_checks = _checks(per_evidence)
    tagged = [(f, a["artifact_id"]) for a, res in per_evidence if res for f in res.findings]
    if facts is not None:
        tagged += [
            (f, None)
            for f in detect_transaction(
                facts,
                vietqrs=vietqrs,
                checks=per_checks,
                product_visions=product_visions,
            )
        ]
    pool = ThreadPoolExecutor(max_workers=2)
    try:
        deadline = time.monotonic() + _LIVE_LOOKUP_TIMEOUT
        fut_bank = pool.submit(_bank_account_reputation, facts, vietqrs, config)
        fut_price = pool.submit(check_market_price, facts, config)
        try:
            bank_findings, bank_checks = fut_bank.result(timeout=max(0.01, deadline - time.monotonic()))
        except FuturesTimeoutError:
            bank_findings = []
            bank_checks = _timeout_bank_checks(facts, vietqrs)
        try:
            price_findings, price_checks = fut_price.result(timeout=max(0.01, deadline - time.monotonic()))
        except FuturesTimeoutError:
            price_findings = []
            price_checks = (
                [Check(
                    target=facts.product.value,
                    kind="product",
                    check="market_price",
                    status="tool_error",
                    detail="quá thời gian chờ (8s)",
                )]
                if facts and facts.product and facts.asking_price_vnd
                else []
            )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    tagged += [(f, None) for f in bank_findings]
    tagged += [(f, None) for f in price_findings]
    explored = store.get_exploration(session_id)
    probe_nodes = explored["nodes"] if is_exploration_fresh(explored, based_on(store, session_id)) else []
    linked = exploration_finding(probe_nodes)
    if linked:
        tagged.append((linked, None))
    findings = _dedupe(_drop_overlaps(tagged, engine), engine)
    scored = engine.score(findings)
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

    pay_after_inspection = bool(
        facts
        and facts.payment_method
        and is_safe_payment_fact(
            facts.payment_method,
            evidence_texts={a["artifact_id"]: (a.get("text") or "") for a in atts},
        )
    )
    if any(f.severity == "critical" for f in findings) or scored.score >= config.scoring.likely_phishing_threshold:
        verdict = CaseVerdict.HIGH_RISK  # a critical sign alone stops the deal (noisy-OR caps it near 59)
    elif scored.score >= config.scoring.suspicious_threshold:
        verdict = CaseVerdict.SUSPICIOUS
    elif (not missing and not stale and pay_after_inspection
          and not any(f.severity in ("medium", "high") for f in findings)):
        verdict = CaseVerdict.LOW_RISK
    else:
        verdict = CaseVerdict.VERIFICATION_REQUIRED

    transfer_gate = _transfer_gate(verdict, findings, facts, vietqrs)
    verification_kit = (
        build_verification_kit(
            facts,
            missing,
            checks,
            product_visions,
            evidence_texts=[a.get("text") or "" for a in atts],
        )
        if atts
        else None
    )

    return CaseAssessment(
        session_id=session_id, verdict=verdict, score=scored.score, summary=_SUMMARY[verdict],
        findings=findings, contributions=scored.contributions,
        reasons=_reasons(findings, per_evidence, engine),
        evidence=[EvidenceSummary(evidence_id=a["artifact_id"], file=a.get("filename"), kind=a.get("kind"),
                                  score=res.score if res else None, tools=_tools(res),
                                  facts=_facts_from(facts, a["artifact_id"]),
                                  product_hint=_product_hint(store, session_id, a)) for a, res in per_evidence],
        facts_version=versions[-1]["version"] if versions else None, facts_stale=stale,
        missing=missing, not_checked=[c for c in NOT_CHECKED if c not in {k.check for k in checks if k.status in ("hit", "no_match", "ok", "miss")}],
        checks=checks, transfer_gate=transfer_gate, verification_kit=verification_kit,
    )


def _case_basis(store: SessionStore, session_id: str) -> tuple:
    rows = store.connect().execute(
        "SELECT id, artifact_id, COALESCE(text, ''), COALESCE(artifact, ''), COALESCE(result, '') "
        "FROM attachments WHERE session_id=? ORDER BY rowid",
        (session_id,),
    ).fetchall()
    input_sig = tuple(
        (
            r[0],
            r[1],
            hashlib.sha256(r[2].encode("utf-8")).hexdigest(),
            hashlib.sha256(r[3].encode("utf-8")).hexdigest(),
        )
        for r in rows
    )
    result_digests = {
        r[1]: hashlib.sha256(r[4].encode("utf-8")).hexdigest()
        for r in rows
        if r[4]
    }
    return (input_sig, result_digests, len(store.get_facts(session_id)), store.get_exploration(session_id))


def case_json(store: SessionStore, session_id: str, config: Config) -> str:
    explored = store.get_exploration(session_id)
    exp_fresh = is_exploration_fresh(explored, based_on(store, session_id))
    exp_nodes = explored["nodes"] if (explored and exp_fresh) else []
    all_unchecked_exp = bool(exp_nodes) and all(
        n.get("status") in ("not_checked", "tool_error") for n in exp_nodes
    )
    salt = (
        f"v{RESULT_VERSION}:p{PROBE_VERSION}:ef{int(exp_fresh)}:"
        f"{intel_version(config.threat_intel.db_path)}:{config.model_dump_json()}"
    )
    pre_stamp = store.inputs_stamp(session_id, salt)
    saved = store.get_assessment(session_id)
    if saved and saved[0] == pre_stamp:
        return saved[1]
    err_cached = _ERR_CASE_CACHE.get((session_id, pre_stamp))
    if isinstance(err_cached, str):
        return err_cached
    pre_basis = _case_basis(store, session_id)
    prev_map = getattr(_CONSUMED_RESULTS, "map", None)
    _CONSUMED_RESULTS.map = {}
    try:
        assessed = assess_case(store, session_id, config)
        consumed = dict(_CONSUMED_RESULTS.map)
    finally:
        _CONSUMED_RESULTS.map = prev_map
    data = assessed.model_dump_json()
    post_stamp = store.inputs_stamp(session_id, salt)
    (pre_in, pre_res, pre_facts, pre_exp) = pre_basis
    (post_in, post_res, post_facts, post_exp) = _case_basis(store, session_id)
    inputs_ok = (post_in == pre_in and post_facts == pre_facts and post_exp == pre_exp)
    if consumed:
        results_ok = (
            all(post_res.get(aid) == dig for aid, dig in consumed.items())
            and all(post_res.get(aid) == dig for aid, dig in pre_res.items() if aid not in consumed)
            and set(post_res).issubset(set(pre_res) | set(consumed))
        )
    else:
        results_ok = (post_res == pre_res)
    if inputs_ok and results_ok:
        if all_unchecked_exp or any(c.status == "tool_error" for c in assessed.checks):
            _ERR_CASE_CACHE.set((session_id, post_stamp), data, ttl_seconds=60.0)
        else:
            store.set_assessment(session_id, post_stamp, data)
    return data


def cached_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    return CaseAssessment.model_validate_json(case_json(store, session_id, config))


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #

@router.get("/result/{artifact_id}")
def result(artifact_id: str) -> JSONResponse:
    pair = get_artifact(artifact_id)
    if pair is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy hoặc đã hết hạn mã bằng chứng.")
    return JSONResponse(pair[1].model_dump(mode="json"))


@router.get("/assess/{session_id}", response_model=CaseAssessment)
def assess(session_id: str) -> Response:
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy phiên.")
        return Response(case_json(store, session_id, settings_store.effective()), media_type="application/json")
    finally:
        store.close()


@router.post("/cases/{session_id}/explore")
def explore(session_id: str) -> JSONResponse:
    from detectors.analyzers.web_live import _web_fetch_allowed

    cfg = settings_store.effective()
    if not _web_fetch_allowed(cfg):
        raise HTTPException(
            status_code=409,
            detail="Cần bật kết nối mạng và quyền đọc trang web để chạy Điều tra sâu.",
        )
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy phiên.")
        nodes = explore_case(store, session_id, cfg)
        return JSONResponse({"nodes": nodes})
    finally:
        store.close()


@router.post("/cases/{session_id}/evidence/{artifact_id}/product")
def confirm_product(session_id: str, artifact_id: str) -> JSONResponse:
    from detectors.live_intel import reverse_image
    from detectors.vision_inspect import inspect_product_image

    cfg = settings_store.effective()
    if not cfg.assistant.allow_network:
        raise HTTPException(status_code=409, detail="Cần bật kết nối mạng để tìm ảnh trùng và soi tình trạng máy.")
    store = open_session_store()
    try:
        att = next((a for a in store.get_attachments(session_id)
                    if a["artifact_id"] == artifact_id and a.get("bytes_ref")), None)
        saved = store.get_artifact_json(session_id, artifact_id) if att else None
        if not att or not saved:
            raise HTTPException(status_code=404, detail="không tìm thấy ảnh")
        p = Path(att["bytes_ref"])
        if not p.is_file():
            raise HTTPException(status_code=404, detail="Tệp ảnh gốc không còn trên đĩa.")
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise HTTPException(status_code=404, detail="Tệp ảnh gốc không còn trên đĩa.") from exc
        artifact = EmailArtifact.model_validate_json(saved)
        sha = artifact.image_sha256 or att.get("sha256") or ""
        status, detail, pages = reverse_image(raw, sha)
        artifact.product_photo = True
        artifact.image_web = {"status": status, "detail": detail, "pages": pages}
        artifact.product_vision = inspect_product_image(raw, sha, cfg)
        store.set_evidence(session_id, artifact_id, att.get("text") or "", artifact.model_dump_json())
        result = analyze_artifact(artifact, cfg)
        remember(artifact, result, session_id)
        store.set_result_json(session_id, artifact_id, result.model_dump_json())
        record_evidence_intel(session_id, artifact_id, cfg)
        return JSONResponse({"image_web": artifact.image_web, "product_vision": artifact.product_vision})
    finally:
        store.close()


@router.get("/cases/{session_id}/explore")
def get_explore(session_id: str) -> JSONResponse:
    store = open_session_store()
    try:
        explored = store.get_exploration(session_id)
        fresh = is_exploration_fresh(explored, based_on(store, session_id))
        return JSONResponse({"nodes": explored["nodes"] if fresh else [], "fresh": fresh})
    finally:
        store.close()


@router.get("/assess/{session_id}/report", response_class=HTMLResponse)
def assess_report(session_id: str) -> HTMLResponse:
    """The case verdict as a page: reasons with locations + the evidence with suspicious words marked."""
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy phiên.")
        atts = store.get_attachments(session_id)
        versions = store.get_facts(session_id)
        facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None
        vietqrs = _case_vietqrs(store, session_id, atts)
        assessment = cached_case(store, session_id, settings_store.effective())
        html = render_report(assessment, atts, facts=facts, vietqrs=vietqrs)
    finally:
        store.close()
    return HTMLResponse(html, headers={"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff"})
