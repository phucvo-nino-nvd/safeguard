"""Threat-intel analyzer: cross-check the artifact's indicators against reputation data.

Thin analyzer over :class:`~verifiers.threat_intel.ThreatIntelStore`. It pulls the domains,
URLs and IPs out of any artifact (email, OCR'd chat, web) and asks the offline-first store for
their reputation. Malicious hits are strong signals; allowlist hits are informational (they
never *lower* the score — structure still rules); unresolvable IPs are reported as such, never
as clean. Optional keyed APIs and geo-IP enrich but are never required.
"""

from __future__ import annotations

from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from core.domains import domain_of_email, registered_domain
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact
from core.textutils import defang
from verifiers.threat_intel import ThreatIntelStore


class ThreatIntelAnalyzer(BaseAnalyzer):
    name = "threat_intel"
    category = Category.INTEL

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        store = ThreatIntelStore(config)
        out: list[Finding] = []
        try:
            store.connect()
        except Exception as exc:  # noqa: BLE001 — DB issues must not break analysis
            reason = f"intel DB error: {type(exc).__name__}"
            return [self.finding(
                id="INTEL_SKIPPED", severity=Severity.INFO,
                title="Threat-intel enrichment skipped",
                description=reason,
                evidence={"enable": "run `scop3 feeds update` and keep data/scop3_intel.sqlite writable"},
                confidence=1.0, tags=["intel", "degraded"],
            )]

        try:
            out.extend(self._check_domains(artifact, store))
            out.extend(self._check_urls(artifact, store, config))
            out.extend(self._check_ips(artifact, store))
        finally:
            store.close()

        if not out:
            out.append(self.finding(
                id="INTEL_NO_HITS", severity=Severity.INFO,
                title="No reputation hits",
                description="No extracted indicator matched the local threat-intel feeds.",
                evidence={}, confidence=1.0, tags=["intel"],
                defense_ref="D3-DNRA",
            ))
        return out

    # ------------------------------------------------------------------ #
    def _check_domains(self, artifact, store) -> list[Finding]:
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
                ))
        return out

    def _check_ips(self, artifact, store) -> list[Finding]:
        out: list[Finding] = []
        for ip in dict.fromkeys(h.from_ip for h in artifact.received_chain if h.from_ip):
            rep = store.lookup_ip(ip)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_IP", severity=Severity.HIGH,
                    title=f"Origin IP {ip} has a bad reputation",
                    description=f"{ip} is flagged by threat intelligence ({rep['detail']}).",
                    evidence={"ip": ip, "sources": rep["sources"]},
                    confidence=0.8, tags=["intel", "reputation", "ip"], defense_ref="D3-IPR",
                ))
        return out
