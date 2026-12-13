from __future__ import annotations

import base64

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _sev(f) -> str:
    return f.severity if isinstance(f.severity, str) else f.severity.value


def _summarize(result) -> dict:
    findings = sorted(result.findings, key=lambda f: _SEV_RANK.get(_sev(f), 0), reverse=True)
    return {
        "top_findings": [
            {"id": f.id, "severity": _sev(f), "title": f.title}
            for f in findings if _sev(f) != "info"
        ][:8],
        "iocs": [{"type": i.type, "value": i.defanged or i.value, "reputation": i.reputation}
                 for i in result.iocs[:12]],
    }


def _t_analyze_content(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.schema import SourceType
    from phases.extractor.main import ingest_text, ingest_url, parse_bytes
    from phases.investigator.tools.risk_detection.artifact import analyze_local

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
        return _summarize(analyze_local(ingest_url(value), config))
    if kind in ("eml", "email", "eml_base64"):
        raw = base64.b64decode(value) if kind == "eml_base64" else value.encode("utf-8", "ignore")
        return _summarize(analyze_local(parse_bytes(raw), config))
    return _summarize(analyze_local(ingest_text(value, SourceType.CHAT), config))


TOOLS = [
    Tool("analyze_content", None,
         "Chạy phân tích tĩnh đầy đủ cho một bằng chứng và trả về findings/IOCs. "
         "Với tệp ĐÃ TẢI LÊN, truyền artifact_id của nó lấy từ khối <case>: sẽ trả về "
         "phân tích đã tính sẵn. KHÔNG dán tên tệp vào dưới dạng text/eml.",
         params({"kind": {"type": "string", "enum": ["text", "url", "eml", "eml_base64", "artifact"]},
               "value": {"type": "string", "description": "văn bản/url/eml thô (bỏ qua khi có artifact_id)"},
               "artifact_id": {"type": "string",
                               "description": "id của một bằng chứng đã đính kèm; khi có, trả về "
                                              "phân tích đã lưu của nó bất kể kind"}}, ["kind"]),
         _t_analyze_content),
]
