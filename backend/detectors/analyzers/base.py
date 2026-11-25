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

from backend.core.config import Config
from backend.core.logging import get_logger
from backend.detectors.schema import Category, Finding, Severity
from backend.intake.schema import EmailArtifact


class DependencyMissing(RuntimeError):
    """Raised internally when an optional dependency needed for full analysis is absent."""

    def __init__(self, what: str, extra: str):
        super().__init__(f"{what} unavailable (install: pip install 'scop3[{extra}]')")
        self.what = what
        self.extra = extra


class BaseAnalyzer:
    """Base class for all analyzers."""

    name: str = "base"
    category: Category = Category.OTHER

    def is_enabled(self, config: Config) -> bool:
        return getattr(config.analyzers, self.name, True)

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError

    # -- convenience ---------------------------------------------------------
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
        i18n_key: Optional[str] = None,
        i18n_params: Optional[dict] = None,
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
            i18n_key=i18n_key,
            i18n_params=i18n_params or {},
        )

    def logger(self):
        return get_logger(self.name)
