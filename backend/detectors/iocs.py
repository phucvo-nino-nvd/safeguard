"""Extract residual indicators of compromise (IOCs) from an analysed artifact.

The report/appendix and the API surface a clean list of the URLs, domains, IPs, emails and
phone numbers an artifact touched, defanged for safe display, and — when a threat-intel store
is supplied — annotated with reputation. Kept separate from any analyzer so every channel
(email, OCR chat, web) produces the same IOC list.
"""

from __future__ import annotations

from typing import Optional, Protocol
from urllib.parse import urlsplit

from backend.core.domains import domain_of_email, is_ip, registered_domain
from backend.detectors.schema import IOC
from backend.intake.schema import EmailArtifact
from backend.core.textutils import defang


class _Reputation(Protocol):  # minimal shape of ThreatIntelStore we rely on
    def lookup_url(self, value: Optional[str]) -> dict: ...
    def lookup_domain(self, value: Optional[str]) -> dict: ...
    def lookup_ip(self, value: Optional[str]) -> dict: ...


def extract_iocs(artifact: EmailArtifact, store: Optional[_Reputation] = None) -> list[IOC]:
    """Collect + dedupe IOCs from an artifact, optionally annotating reputation."""
    out: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: Optional[str], *, defanged: Optional[str] = None,
            reputation: Optional[str] = None, source: Optional[str] = None) -> None:
        if not value:
            return
        value = value.strip()
        key = (kind, value.lower())
        if not value or key in seen:
            return
        seen.add(key)
        out.append(IOC(type=kind, value=value, defanged=defanged, reputation=reputation, source=source))

    # URLs + their domains
    for u in artifact.urls:
        rep = store.lookup_url(u.href)["reputation"] if store else None
        add("url", u.href, defanged=defang(u.href), reputation=rep, source=u.source)
        dom = registered_domain(u.host) if u.host else None
        if dom:
            drep = store.lookup_domain(dom)["reputation"] if store else None
            add("domain", dom, defanged=defang(dom), reputation=drep)

    # Sender / reply identities
    for addr in [artifact.from_addr, artifact.return_path, *artifact.reply_to]:
        add("email", addr, defanged=defang(addr) if addr else None)
        dom = registered_domain(domain_of_email(addr)) if addr else None
        if dom:
            drep = store.lookup_domain(dom)["reputation"] if store else None
            add("domain", dom, defanged=defang(dom), reputation=drep)

    # Origin IPs from the delivery path
    for hop in artifact.received_chain:
        if hop.from_ip and is_ip(hop.from_ip):
            iprep = store.lookup_ip(hop.from_ip)["reputation"] if store else None
            add("ip", hop.from_ip, reputation=iprep, source="received")

    # Phones / attachment hashes (multichannel)
    for phone in artifact.phones:
        add("phone", phone)
    for att in artifact.attachments:
        add("sha256", att.sha256, source=att.filename)

    return out
