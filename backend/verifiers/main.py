"""Permissioned tool registry for the assistant.

Each tool wraps an existing, safe Scop3 capability with a JSON schema (advertised to the model)
and a **permission key**. Two gates apply before a tool runs: it must be listed in
``config.assistant.allowed_tools`` AND pass :func:`_permitted` (its permission is on, and any
network‑touching tool additionally requires the master ``allow_network``). The model is only
shown schemas it is actually allowed to call, so it cannot even name a blocked tool. Tools never
raise — they return ``{"error": ...}``.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from backend.core import settings_store
from backend.core.config import Config
from backend.core.logging import get_logger
from backend.verifiers.schema import Resolver, Tool

log = get_logger("llm.tools")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _sev(f) -> str:
    return f.severity if isinstance(f.severity, str) else f.severity.value


def _summarize(result) -> dict:
    findings = sorted(result.findings, key=lambda f: _SEV_RANK.get(_sev(f), 0), reverse=True)
    verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
    return {
        "verdict": verdict,
        "score": result.score,
        "summary": result.summary,
        "top_findings": [
            {"id": f.id, "severity": _sev(f), "title": f.title, "technique": f.attack_technique}
            for f in findings if _sev(f) != "info"
        ][:8],
        "iocs": [{"type": i.type, "value": i.defanged or i.value, "reputation": i.reputation}
                 for i in result.iocs[:12]],
    }


def _excerpt(html: str, limit: int = 600) -> str:
    import re
    text = re.sub(r"<[^>]+>", " ", html or "")
    return " ".join(text.split())[:limit]


# --------------------------------------------------------------------------- #
# Tool implementations
# --------------------------------------------------------------------------- #
def _t_analyze_content(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.intake.schema import SourceType
    from backend.intake.main import ingest_text, ingest_url
    from backend.assessor.main import analyze_artifact, analyze_bytes

    kind = (args.get("kind") or "text").lower()
    value = (args.get("value") or "").strip()
    aid = (args.get("artifact_id") or "").strip()
    # An attached file is ALREADY analyzed: if an artifact_id is supplied (or kind=artifact),
    # always return that stored analysis, whatever `kind` says — never re-analyze the filename
    # sitting in `value` (that would score the literal string, not the email).
    if aid or kind == "artifact":
        rid = aid or value
        pair = resolver(rid) if resolver else None
        if not pair:
            return {"error": f"unknown artifact_id {rid!r}; use the id from the attachments note"}
        return _summarize(pair[1])
    if kind == "url":
        return _summarize(analyze_artifact(ingest_url(value), config))
    if kind in ("eml", "email", "eml_base64"):
        import base64
        raw = base64.b64decode(value) if kind == "eml_base64" else value.encode("utf-8", "ignore")
        return _summarize(analyze_bytes(raw, config)[1])
    return _summarize(analyze_artifact(ingest_text(value, SourceType.CHAT), config))


def _t_lookup_reputation(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.core.domains import is_ip
    from backend.verifiers.threat_intel import ThreatIntelStore

    indicator = (args.get("indicator") or "").strip()
    kind = (args.get("kind") or "").lower()
    store = ThreatIntelStore(config)
    store.connect()
    try:
        if kind == "ip" or is_ip(indicator):
            return store.lookup_ip(indicator)
        if kind == "url" or "://" in indicator:
            return store.lookup_url(indicator)
        return store.lookup_domain(indicator)
    finally:
        store.close()


def _t_check_brand(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.detectors.analyzers.platform_verify import PlatformVerifyAnalyzer
    from backend.intake.main import ingest_url

    target = (args.get("url") or args.get("domain") or "").strip()
    # check_brand is an offline (permission=None) tool. platform_verify's optional live-DNS check
    # is a separate CLI flag; suppress it here unless the assistant has network permission, so a
    # model-supplied domain can never trigger outbound DNS while allow_network is off.
    cfg = config
    if config.platform_verify.enable_live_check and not config.assistant.allow_network:
        cfg = config.model_copy(deep=True)
        cfg.platform_verify.enable_live_check = False
    findings = PlatformVerifyAnalyzer().analyze(ingest_url(target), cfg)
    return {"findings": [{"id": f.id, "severity": _sev(f), "title": f.title, "evidence": f.evidence}
                         for f in findings]}


def _t_generate_typosquats(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.detectors.analyzers.platform_verify import generate_permutations

    domain = (args.get("domain") or "").strip()
    limit = int(args.get("limit") or config.platform_verify.max_permutations)
    return {"domain": domain, "permutations": sorted(generate_permutations(domain, limit))}


def _t_geoip(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.verifiers.threat_intel import ThreatIntelStore

    store = ThreatIntelStore(config)
    store.connect()
    try:
        return store.geoip((args.get("ip") or "").strip()) or {"error": "no geo data / offline"}
    finally:
        store.close()


def _t_fetch_page(args: dict, config: Config, resolver: Resolver) -> dict:
    import requests

    from backend.detectors.analyzers.web_live import WebLiveAnalyzer, detect_credential_form

    url = (args.get("url") or "").strip()
    final_url, html, error = WebLiveAnalyzer()._safe_fetch(url, config.web_live, requests)
    if error:
        return {"error": error, "url": url}
    return {"final_url": final_url, "bytes": len(html),
            "has_credential_form": detect_credential_form(html), "text_excerpt": _excerpt(html)}


def _t_web_search(args: dict, config: Config, resolver: Resolver) -> dict:
    from backend.verifiers.websearch import web_search

    return {"results": web_search(args.get("query") or "", config)}


# --------------------------------------------------------------------------- #
# Registry + dispatch
# --------------------------------------------------------------------------- #
def _obj(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required}


REGISTRY: dict[str, Tool] = {t.name: t for t in [
    Tool("analyze_content", None,
         "Run Scop3's full static analysis and return verdict/score/findings/IOCs. To analyze an "
         "ATTACHED file, pass its artifact_id from the attachments note — that returns Scop3's "
         "already-computed analysis. Do NOT paste a filename as text/eml.",
         _obj({"kind": {"type": "string", "enum": ["text", "url", "eml", "eml_base64", "artifact"]},
               "value": {"type": "string", "description": "the raw text/url/eml (ignored when artifact_id is set)"},
               "artifact_id": {"type": "string",
                               "description": "id of an attached artifact; when set, its stored "
                                              "analysis is returned regardless of kind"}}, ["kind"]),
         _t_analyze_content),
    Tool("lookup_reputation", None,
         "Look up a URL/domain/IP in the local offline threat-intel feeds.",
         _obj({"indicator": {"type": "string"}, "kind": {"type": "string", "enum": ["url", "domain", "ip"]}},
              ["indicator"]),
         _t_lookup_reputation),
    Tool("check_brand", None,
         "Check a URL/domain against official-brand domains: impersonation / typosquat.",
         _obj({"url": {"type": "string"}, "domain": {"type": "string"}}, []),
         _t_check_brand),
    Tool("generate_typosquats", None,
         "Generate dnstwist-style typosquat permutations of a domain.",
         _obj({"domain": {"type": "string"}, "limit": {"type": "integer"}}, ["domain"]),
         _t_generate_typosquats),
    Tool("geoip", "allow_network",
         "Geolocate an IP (keyless). Requires network permission.",
         _obj({"ip": {"type": "string"}}, ["ip"]),
         _t_geoip),
    Tool("fetch_page", "allow_web_fetch",
         "Safely fetch a page's structure (no JS, no forms, SSRF-guarded). Requires fetch permission.",
         _obj({"url": {"type": "string"}}, ["url"]),
         _t_fetch_page),
    Tool("web_search", "allow_web_search",
         "Search the web to cross-check a domain/brand/claim. Requires search permission.",
         _obj({"query": {"type": "string"}}, ["query"]),
         _t_web_search),
]}


def _permitted(tool: Tool, config: Config) -> bool:
    ac = config.assistant
    p = tool.permission
    if p is None:
        return True
    if p in ("allow_web_search", "allow_web_fetch"):
        return bool(ac.allow_network and getattr(ac, p))
    if p == "allow_network":
        return bool(ac.allow_network)
    return bool(getattr(ac, p, False))


def enabled_tools(config: Config) -> list[dict]:
    """Function schemas the model may call now (in allowed_tools AND permitted)."""
    ac = config.assistant
    return [{"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in REGISTRY.values() if t.name in ac.allowed_tools and _permitted(t, config)]


def call_tool(name: str, arguments: dict, config: Config, resolver: Resolver = None) -> dict:
    """Run a tool if allowed + permitted; compact JSON result. Never raises."""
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
        log.debug("tool %s failed: %s", name, exc)
        return {"error": f"{type(exc).__name__}: {exc}"}


# --------------------------------------------------------------------------- #
# Endpoints: local threat-intel feeds (ported from scop3/api/app.py)
# --------------------------------------------------------------------------- #
router = APIRouter(tags=["verifiers"])


@router.get("/feeds/status")
def feeds_status() -> JSONResponse:
    from backend.verifiers.threat_intel import ThreatIntelStore

    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        return JSONResponse(store.stats())
    finally:
        store.close()


@router.post("/feeds/update")
def feeds_update() -> JSONResponse:
    from backend.verifiers.threat_intel import ThreatIntelStore

    store = ThreatIntelStore(settings_store.CONFIG)
    try:
        return JSONResponse({"results": store.sync()})
    finally:
        store.close()

