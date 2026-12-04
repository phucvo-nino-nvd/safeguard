from __future__ import annotations

from typing import Optional

from common.config import Config
from common.schema import Category, Finding, Severity


class BaseAnalyzer:

    name: str = "base"
    category: Category = Category.OTHER

    def is_enabled(self, config: Config) -> bool:
        return getattr(config.analyzers, self.name, True)

    def finding(
        self,
        id: str,
        severity: Severity,
        title: str,
        description: str,
        *,
        category: Optional[Category] = None,
        evidence: Optional[dict] = None,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
        tags: Optional[list[str]] = None,
        attack_technique: Optional[str] = None,
        defense_ref: Optional[str] = None,
    ) -> Finding:
        return Finding(
            id=id,
            analyzer=self.name,
            category=category or self.category,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence or {},
            confidence=confidence,
            recommendation=recommendation,
            tags=tags or [],
            attack_technique=attack_technique,
            defense_ref=defense_ref,
        )
