"""The analyzer contract.

Every analyzer is a small class that takes an immutable :class:`EmailArtifact` plus the
:class:`Config` and returns a list of :class:`Finding`. Analyzers never mutate the artifact
and never talk to each other — that decoupling is what lets them run in any order (or in
parallel) and be tested in isolation.

Analyzers **degrade gracefully**: if an optional dependency or network egress is missing,
they emit an ``INFO`` finding explaining what was skipped rather than raising. The pipeline
records this in ``AnalysisResult.analyzer_status``.
"""

from __future__ import annotations

from typing import Optional

from core.config import Config
from detectors.schema import Category, Finding, Severity


class BaseAnalyzer:
    """Base class for all analyzers."""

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
