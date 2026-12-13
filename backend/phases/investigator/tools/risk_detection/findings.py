from __future__ import annotations

from common.schema import Fact, Finding, Severity


def _cite(*facts: Fact) -> list[dict]:
    return [{"value": f.value, "source": f.source, "quote": f.quote} for f in facts]


def transaction_finding(id: str, severity: Severity, title: str, description: str, facts: list[Fact], *,
         confidence: float, recommendation: str, **evidence) -> Finding:
    return Finding(id=id, analyzer="transaction", severity=severity,
                   title=title, description=description, evidence={"facts": _cite(*facts), **evidence},
                   confidence=confidence, recommendation=recommendation)
