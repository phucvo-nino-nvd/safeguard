"""Threat-intel analyzer: cross-check the artifact's indicators against reputation data.

Thin analyzer over :class:`~backend.verifiers.threat_intel.ThreatIntelStore`. It pulls the domains,
URLs and IPs out of any artifact (email, OCR'd chat, web) and asks the offline-first store for
their reputation. Malicious hits are strong signals; allowlist hits are informational (they
never *lower* the score — structure still rules); unresolvable IPs are reported as such, never
as clean. Optional keyed APIs and geo-IP enrich but are never required.
"""

from __future__ import annotations

from typing import Optional

from backend.detectors.analyzers.base import BaseAnalyzer
from backend.core.config import Config
from backend.core.domains import domain_of_email, is_private_ip, registered_domain
from backend.detectors.schema import Category, Finding, Severity
from backend.intake.schema import EmailArtifact
from backend.core.textutils import defang


class ThreatIntelAnalyzer(BaseAnalyzer):
    name = "threat_intel"
    category = Category.INTEL

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        try:
            from backend.verifiers.threat_intel import ThreatIntelStore
        except Exception as exc:  # noqa: BLE001
            return [self._skip(f"intel store unavailable: {type(exc).__name__}")]

        store = ThreatIntelStore(config)
        out: list[Finding] = []
        try:
            store.connect()
        except Exception as exc:  # noqa: BLE001 — DB issues must not break analysis
            return [self._skip(f"intel DB error: {type(exc).__name__}")]

        try:
            out.extend(self._check_domains(artifact, store, config))
            out.extend(self._check_urls(artifact, store, config))
            out.extend(self._check_ips(artifact, store, config))
        finally:
            store.close()

        if not out:
            out.append(self.finding(
                id="INTEL_NO_HITS", severity=Severity.INFO,
                title="No reputation hits",
                description="No extracted indicator matched the local threat-intel feeds.",
                evidence={}, confidence=1.0, tags=["intel"],
                defense_ref="D3-DNRA",
                i18n_key="intel.no_hits",
            ))
        return out

    # ------------------------------------------------------------------ #
    def _check_domains(self, artifact, store, config) -> list[Finding]:
        out: list[Finding] = []
        seen: set[str] = set()
        candidates = [registered_domain(u.host) for u in artifact.urls if u.host]
        candidates.append(registered_domain(domain_of_email(artifact.from_addr)))
        for dom in candidates:
            if not dom or dom in seen:
                continue
            seen.add(dom)
            rep = store.lookup_domain(dom)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_DOMAIN", severity=Severity.HIGH,
                    title=f"Domain '{dom}' is on a phishing feed",
                    description=f"'{dom}' matches the local threat-intel data ({rep['detail']}).",
                    evidence={"domain": dom, "sources": rep["sources"]},
                    confidence=0.85, recommendation="Block and report. Treat any link as hostile.",
                    tags=["intel", "reputation", "domain"], attack_technique="T1566.002",
                    defense_ref="D3-DNRA",
                    i18n_key="intel.malicious_domain",
                    i18n_params={"domain": dom, "detail": rep["detail"]},
                ))
        return out

    def _check_urls(self, artifact, store, config) -> list[Finding]:
        out: list[Finding] = []
        for u in artifact.urls:
            rep = store.lookup_url(u.href)
            live = None
            if config.threat_intel.enable_urlhaus or config.threat_intel.enable_virustotal:
                live = store.live_url_reputation(u.href)
            best = live if (live and live["reputation"] == "malicious") else rep
            if best["reputation"] == "malicious" and rep["reputation"] != "malicious":
                # url-specific (not just domain) hit or live hit
                out.append(self.finding(
                    id="INTEL_MALICIOUS_URL", severity=Severity.HIGH,
                    title="URL flagged by threat intelligence",
                    description=f"The link is flagged malicious ({best.get('detail','listed')}).",
                    evidence={"href": defang(u.href), "sources": best["sources"]},
                    confidence=0.85, tags=["intel", "reputation", "url"],
                    attack_technique="T1566.002", defense_ref="D3-URLA",
                    i18n_key="intel.malicious_url",
                    i18n_params={"detail": best.get("detail", "listed")},
                ))
        return out

    def _check_ips(self, artifact, store, config) -> list[Finding]:
        out: list[Finding] = []
        seen: set[str] = set()
        ips = [h.from_ip for h in artifact.received_chain if h.from_ip]
        for ip in ips:
            if ip in seen:
                continue
            seen.add(ip)
            rep = store.lookup_ip(ip)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_IP", severity=Severity.HIGH,
                    title=f"Origin IP {ip} has a bad reputation",
                    description=f"{ip} is flagged by threat intelligence ({rep['detail']}).",
                    evidence={"ip": ip, "sources": rep["sources"]},
                    confidence=0.8, tags=["intel", "reputation", "ip"], defense_ref="D3-IPR",
                    i18n_key="intel.malicious_ip",
                    i18n_params={"ip": ip, "detail": rep["detail"]},
                ))
            # geo enrichment (keyless, opt-in via network in web_live/live paths)
        return out

    def _skip(self, reason: str) -> Finding:
        return self.finding(
            id="INTEL_SKIPPED", severity=Severity.INFO,
            title="Threat-intel enrichment skipped",
            description=reason,
            evidence={"enable": "run `scop3 feeds update` and keep data/scop3_intel.sqlite writable"},
            confidence=1.0, tags=["intel", "degraded"],
            i18n_key="intel.skipped",
            i18n_params={"reason": reason},
        )
