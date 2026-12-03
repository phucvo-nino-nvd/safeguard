"""Extract residual indicators of compromise (IOCs) from an analysed artifact.

The report/appendix and the API surface a clean list of the URLs, domains, IPs, emails and
phone numbers an artifact touched, defanged for safe display, and annotated with the reputation
the threat_intel analyzer already looked up (the intel DB is queried in one place only). Kept
separate from any analyzer so every channel (email, OCR chat, web) produces the same IOC list.
"""

from __future__ import annotations

from typing import Optional

from common.domains import domain_of_email, is_ip, registered_domain
from common.schema import IOC
from common.schema import EmailArtifact
from common.textutils import defang


def extract_iocs(artifact: EmailArtifact, reputation: Optional[dict[str, str]] = None) -> list[IOC]:
    """Collect + dedupe IOCs from an artifact, annotated with the threat_intel analyzer's lookups."""
    out: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    def rep(value: Optional[str]) -> Optional[str]:
        return reputation.get(value.lower()) if reputation is not None and value else None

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
        add("url", u.href, defanged=defang(u.href), reputation=rep(u.href), source=u.source)
        dom = registered_domain(u.host) if u.host else None
        if dom:
            drep = rep(dom)
            add("domain", dom, defanged=defang(dom), reputation=drep)

    # Sender / reply identities
    for addr in [artifact.from_addr, artifact.return_path, *artifact.reply_to]:
        add("email", addr, defanged=defang(addr) if addr else None)
        dom = registered_domain(domain_of_email(addr)) if addr else None
        if dom:
            drep = rep(dom)
            add("domain", dom, defanged=defang(dom), reputation=drep)

    # Origin IPs from the delivery path
    for hop in artifact.received_chain:
        if hop.from_ip and is_ip(hop.from_ip):
            iprep = rep(hop.from_ip)
            add("ip", hop.from_ip, reputation=iprep, source="received")

    for addr in artifact.emails:
        add("email", addr, defanged=defang(addr))
        dom = registered_domain(domain_of_email(addr))
        drep = rep(dom)
        if dom and drep != "clean":
            add("domain", dom, defanged=defang(dom), reputation=drep)

    # Phones / attachment hashes (multichannel)
    for phone in artifact.phones:
        add("phone", phone, reputation=rep(phone))
    for att in artifact.attachments:
        add("sha256", att.sha256, source=att.filename)

    return out
