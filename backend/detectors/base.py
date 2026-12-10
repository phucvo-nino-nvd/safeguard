from __future__ import annotations

from typing import Optional

from common.config import Config
from common.schema import Finding, Severity


class BaseAnalyzer:

    name: str = "base"

    def is_enabled(self, config: Config) -> bool:
        return getattr(config.analyzers, self.name, True)

    def finding(
        self,
        id: str,
        severity: Severity,
        title: str,
        description: str,
        *,
        evidence: Optional[dict] = None,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
    ) -> Finding:
        return Finding(
            id=id,
            analyzer=self.name,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence or {},
            confidence=confidence,
            recommendation=recommendation,
        )
