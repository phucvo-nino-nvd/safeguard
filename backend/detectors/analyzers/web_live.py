"""Live web analyzer: safely interrogate the *destinations* a message points to.

Static analysis catches lookalike hosts, but the highest-confidence phishing verdicts come
from the live infrastructure: a domain registered three days ago, a certificate minted this
morning, a page whose only real content is a ``<input type=password>`` posting credentials to
a *different* domain. This analyzer gathers exactly those signals — DNS, RDAP domain age, TLS
certificate, Certificate-Transparency history, and a *static* page fetch — for every URL in
``artifact.urls``.

WHY it is safe to point at hostile URLs
---------------------------------------
This is a defensive tool, so the fetch is deliberately inert:

* **All egress is OFF by default.** Nothing here touches the network unless
  ``config.web_live.allow_network`` is explicitly enabled, and each capability
  (DNS/RDAP/crt.sh/TLS/fetch) is *individually* gated on its own toggle.
* **No JavaScript, ever.** We request bytes with ``requests`` and never execute, render, or
  interpret page scripts. A cloned login page cannot run code against us.
* **No form submission, no payload download.** We read markup to *describe* forms; we never
  POST them and never follow a link that would download a file.
* **Per-hop SSRF guard.** Redirects are expanded *manually*, one hop at a time, and every
  resolved host is checked with :func:`is_private_ip` before we connect — a link that tries
  to bounce us at ``127.0.0.1`` / ``169.254.169.254`` / RFC1918 space is refused.
* **Hard size cap.** The body is read in a stream and truncated at
  ``config.web_live.max_fetch_bytes`` so a hostile server cannot exhaust memory.
* **Read-only.** ``analyze`` never mutates the artifact and never raises: when a dependency
  or the network is absent it emits INFO and, crucially, *never* lowers risk — an
  unreachable RDAP/DNS/CT/fetch is unknown, not clean.

The heavy/optional pieces (``dnspython`` for DNS) are guarded; the module imports and fully
runs on the base install, where it simply emits ``WEB_LIVE_SKIPPED`` and returns.
"""

from __future__ import annotations

import base64
import binascii
import html as _html
import os
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import parse_qsl, unquote, urlparse

import requests

from common.runtime import cache_get, cache_set, http_get
from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from core.domains import email_domains, is_ip, is_private_ip, registered_domain
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact
from core.textutils import defang

# How young (days) an RDAP registration / recent CT cert must be to be a strong signal.
_YOUNG_DOMAIN_DAYS = 90
_RECENT_CERT_DAYS = 14

# Query params that classically wrap a real destination (trackers / open-redirects).
_REDIRECT_PARAMS = {
    "url", "u", "redirect", "redirect_uri", "redirect_url", "r", "next", "dest",
    "destination", "target", "goto", "continue", "return", "returnurl", "link",
    "q", "data", "utm_url",
}

# Markers that a page is running obfuscated / packed JavaScript.
_OBFUSCATED_JS_RE = re.compile(
    r"(eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)|"
    r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)|"
    r"document\.write\s*\(\s*unescape|\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){12,})",
    re.IGNORECASE,
)
_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password[\"']?", re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_ACTION_RE = re.compile(r"\baction\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_LOGIN_HINT_RE = re.compile(r"(name|id)\s*=\s*[\"']?(user(name)?|email|login|passwd|password)\b", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Pure helpers (unit-tested directly on the base install)
# --------------------------------------------------------------------------- #
def detect_credential_form(html: str) -> bool:
    """True when the markup contains a credential-harvesting form.

    Fires on an explicit ``<input type=password>`` (the unambiguous case) or on a ``<form>``
    that carries login-shaped field names (``username``/``email``/``login``/``passwd``). Pure
    string inspection — no parsing library and no JS execution, so it runs on any install.
    """
    if not html:
        return False
    if _PASSWORD_INPUT_RE.search(html):
        return True
    return bool(_FORM_RE.search(html) and _LOGIN_HINT_RE.search(html))


def _host_of(value: Optional[str]) -> Optional[str]:
    """Best-effort host for a URL or bare host string, lowercased, no port."""
    if not value:
        return None
    v = value.strip()
    if "//" not in v and not v.startswith("/"):
        v = "//" + v
    host = urlparse(v).hostname
    return host.lower() if host else None


def _peer_ip(resp) -> Optional[str]:
    """Best-effort ACTUAL peer IP of a streamed requests response (for the SSRF re-check).

    urllib3 exposes the live socket under a few attribute paths across versions; we try each and
    return None if none work (in which case the pre-fetch resolve check still applies).
    """
    raw = getattr(resp, "raw", None)
    if raw is None:
        return None
    getters = (
        lambda: raw._connection.sock.getpeername()[0],
        lambda: raw._fp.fp.raw._sock.getpeername()[0],
        lambda: raw._fp.fp._sock.getpeername()[0],
        lambda: raw.connection.sock.getpeername()[0],
    )
    for getter in getters:
        try:
            return getter()
        except Exception:  # noqa: BLE001
            continue
    return None


def is_external_action(action: Optional[str], page_host: Optional[str]) -> bool:
    """True when a form's ``action`` posts to a different registrable domain than the page.

    Same-page relative actions (``/login``, ``#``, empty) are internal by definition. An
    absolute action to another eTLD+1 is the classic "page looks like your bank, credentials
    go to the attacker" tell.
    """
    if not action:
        return False
    a = action.strip()
    if not a or a.startswith(("#", "/", "?", ".")) or a.startswith(("javascript:", "mailto:", "tel:")):
        return False
    action_host = _host_of(a)
    if not action_host:
        return False
    page = registered_domain(page_host) if page_host else None
    other = registered_domain(action_host)
    if not page or not other:
        return False
    return page != other


def decode_tracking_params(url: str) -> list[str]:
    """Decode base64 / url-encoded redirect targets hidden in a URL's query string.

    Returns any decoded ``http(s)://…`` destinations found in known redirect params (``url``,
    ``u``, ``redirect``, ``data`` …). Catches open-redirect / tracking wrappers such as
    ``safe.example/?u=aHR0cHM6Ly9ldmls…`` that mask the true landing page. Deduped, order-preserving.
    """
    out: list[str] = []
    seen: set[str] = set()
    if not url:
        return out
    try:
        query = urlparse(url if "//" in url else "//" + url).query
    except ValueError:
        return out
    if not query:
        return out
    for key, value in parse_qsl(query, keep_blank_values=False):
        if key.lower() not in _REDIRECT_PARAMS or not value:
            continue
        for cand in _candidate_decodings(value):
            low = cand.lower()
            if low.startswith(("http://", "https://")) and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def _candidate_decodings(value: str) -> list[str]:
    """Yield plausible decodings of a param value: raw, url-decoded, base64-decoded."""
    cands = [value]
    try:
        unq = unquote(value)
        if unq != value:
            cands.append(unq)
    except Exception:  # noqa: BLE001 — decoding is best-effort
        pass
    for candidate in list(cands):
        decoded = _try_b64(candidate)
        if decoded:
            cands.append(decoded)
    return cands


def _try_b64(value: str) -> Optional[str]:
    """Decode a base64/base64url token to ASCII text if it round-trips cleanly, else None."""
    token = value.strip()
    if len(token) < 8 or not re.fullmatch(r"[A-Za-z0-9_\-+/=]+", token):
        return None
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    # Require it to look like text (no control bytes) to avoid false "decodings".
    return text if text.isprintable() else None


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #
class WebLiveAnalyzer(BaseAnalyzer):
    """Gather live infrastructure signals for each destination URL, safely and read-only."""

    name = "web_live"
    category = Category.WEB

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        cfg = config.web_live
        if not (cfg.allow_network or config.assistant.allow_network):
            return [self._skip(
                id="WEB_LIVE_SKIPPED",
                title="Live web analysis skipped (network off)",
                description=(
                    "All web_live egress is disabled. Enable web_live.allow_network for "
                    "DNS/RDAP/crt.sh/TLS/page checks (each still individually gated)."
                ),
                evidence={"enable": "web_live.allow_network=true"},
            )]

        out: list[Finding] = []
        seen_hosts: set[str] = set()
        targets: list[tuple[str, str]] = []
        for item in artifact.urls:
            host = (item.host or _host_of(item.href) or "").lower()
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            targets.append((item.href, host))
        with ThreadPoolExecutor(max_workers=6) as pool:
            for part in pool.map(lambda t: self._host_findings(*t, cfg), targets):
                out.extend(part)
        for domain in email_domains(artifact.emails):
            if domain in seen_hosts:
                continue
            seen_hosts.add(domain)
            out.extend(self._age_findings(domain, cfg))
        return out

    def _host_findings(self, href: str, host: str, cfg) -> list[Finding]:
        out = self._redirect_findings(href)
        if is_ip(host):
            return out
        domain = registered_domain(host) or host
        if cfg.enable_dns:
            out.extend(self._dns_findings(domain))
        out.extend(self._age_findings(domain, cfg))
        if cfg.enable_tls:
            out.extend(self._tls_findings(host, cfg))
        if cfg.enable_fetch:
            out.extend(self._fetch_findings(href, host, cfg))
        return out

    # ------------------------------------------------------------------ #
    # Offline / pure signal
    # ------------------------------------------------------------------ #
    def _redirect_findings(self, href: str) -> list[Finding]:
        decoded = decode_tracking_params(href)
        if not decoded:
            return []
        return [self.finding(
            id="WEB_REDIRECT_DECODED", severity=Severity.MEDIUM,
            title="Link giấu một địa chỉ đích khác bên trong",
            description=(
                "A query parameter encodes a different destination (base64/url-encoded). "
                "The visible link masks where the click actually lands."
            ),
            evidence={"href": defang(href), "decoded": [defang(d) for d in decoded]},
            confidence=0.7, recommendation="Treat the decoded destination as the real target.",
            tags=["web", "redirect", "obfuscation"],
            attack_technique="T1566.002", defense_ref="D3-URLA",
        )]

    # ------------------------------------------------------------------ #
    # DNS (optional dnspython)
    # ------------------------------------------------------------------ #
    def _dns_findings(self, domain: str) -> list[Finding]:
        try:
            import dns.resolver  # type: ignore
        except Exception:  # noqa: BLE001 — dnspython is optional
            return [self._skip(
                id="WEB_DNS_SKIPPED",
                title="DNS checks skipped (dnspython absent)",
                description="Install dnspython to resolve A/AAAA/MX/NS/TXT for destinations.",
                evidence={"domain": domain},
            )]
        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            try:
                answers = dns.resolver.resolve(domain, rtype, lifetime=5.0)  # type: ignore[attr-defined]
                records[rtype] = [str(r) for r in answers][:10]
            except Exception:  # noqa: BLE001 — NXDOMAIN / no-record / timeout are all "no data"
                records[rtype] = []
        if not any(records.values()):
            return [self.finding(
                id="WEB_DNS_NXDOMAIN", severity=Severity.INFO,
                title=f"No DNS records resolved for {domain}",
                description="The destination domain returned no A/AAAA/MX/NS/TXT records.",
                evidence={"domain": domain}, confidence=0.6,
                tags=["web", "dns"], defense_ref="D3-DNRA",
            )]
        return [self.finding(
            id="WEB_DNS_RESOLVED", severity=Severity.INFO,
            title=f"DNS records for {domain}",
            description="Resolved live DNS records for the destination (context, not a verdict).",
            evidence={"domain": domain, "records": records}, confidence=1.0,
            tags=["web", "dns"], defense_ref="D3-DNRA",
        )]

    # ------------------------------------------------------------------ #
    # RDAP domain age
    # ------------------------------------------------------------------ #
    def _age_findings(self, domain: str, cfg) -> list[Finding]:
        rdap = self._rdap_findings(domain, cfg) if cfg.enable_rdap else []
        dated = any(f.id in ("WEB_DOMAIN_YOUNG", "WEB_DOMAIN_AGE") for f in rdap)
        return rdap + (self._crtsh_findings(domain, cfg, age=not dated) if cfg.enable_crtsh else [])

    def _rdap_findings(self, domain: str, cfg) -> list[Finding]:
        url = f"https://rdap.org/domain/{domain}"
        try:
            resp = http_get(
                url, timeout=cfg.request_timeout,
                headers={"User-Agent": cfg.user_agent, "Accept": "application/rdap+json"},
                allow_redirects=True,
            )
        except Exception as exc:  # noqa: BLE001
            return [self._probe_failed("RDAP", domain, exc)]
        if resp.status_code != 200:
            return [self.finding(
                id="WEB_RDAP_NODATA", severity=Severity.INFO,
                title=f"RDAP returned no data for {domain}",
                description=f"RDAP responded HTTP {resp.status_code}; domain age unknown (not clean).",
                evidence={"domain": domain, "status": resp.status_code}, confidence=0.6,
                tags=["web", "rdap"], defense_ref="D3-DNRA",
            )]
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            return [self._probe_failed("RDAP", domain, "invalid JSON")]
        reg = _rdap_registration_date(data)
        if reg is None:
            return [self.finding(
                id="WEB_RDAP_NODATE", severity=Severity.INFO,
                title=f"RDAP registration date missing for {domain}",
                description="RDAP had no registration event; age unknown (not treated as clean).",
                evidence={"domain": domain}, confidence=0.6,
                tags=["web", "rdap"], defense_ref="D3-DNRA",
            )]
        age_days = (datetime.now(timezone.utc) - reg).days
        if age_days < _YOUNG_DOMAIN_DAYS:
            return [self.finding(
                id="WEB_DOMAIN_YOUNG", severity=Severity.HIGH,
                title=f"Tên miền '{domain}' mới đăng ký {age_days} ngày",
                description=(
                    f"'{domain}' was registered on {reg.date().isoformat()} ({age_days}d ago). "
                    "Freshly registered domains are a hallmark of phishing infrastructure."
                ),
                evidence={"domain": domain, "registered": reg.isoformat(), "age_days": age_days},
                confidence=0.85, recommendation="Treat links to this domain as hostile.",
                tags=["web", "rdap", "domain-age"],
                attack_technique="T1566.002", defense_ref="D3-DNRA",
            )]
        return [self.finding(
            id="WEB_DOMAIN_AGE", severity=Severity.INFO,
            title=f"Destination domain '{domain}' age: {age_days} days",
            description=f"'{domain}' registered {reg.date().isoformat()} ({age_days}d ago).",
            evidence={"domain": domain, "registered": reg.isoformat(), "age_days": age_days},
            confidence=1.0, tags=["web", "rdap", "domain-age"], defense_ref="D3-DNRA",
        )]

    # ------------------------------------------------------------------ #
    # crt.sh Certificate Transparency
    # ------------------------------------------------------------------ #
    def _crtsh_findings(self, domain: str, cfg, age: bool = False) -> list[Finding]:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        try:
            resp = http_get(
                url, timeout=max(cfg.request_timeout, cfg.crtsh_timeout),
                headers={"User-Agent": cfg.user_agent, "Accept": "application/json"},
                allow_redirects=True,
            )
        except Exception as exc:  # noqa: BLE001
            return [self._probe_failed("crt.sh", domain, exc)]
        if resp.status_code != 200:
            return [self._probe_failed("crt.sh", domain, f"HTTP {resp.status_code}")]
        try:
            entries = resp.json()
        except Exception:  # noqa: BLE001
            return [self._probe_failed("crt.sh", domain, "invalid JSON")]
        if not isinstance(entries, list) or not entries:
            return [self.finding(
                id="WEB_CT_NONE", severity=Severity.INFO,
                title=f"No Certificate Transparency records for {domain}",
                description="crt.sh returned no CT entries (context; absence is not innocence).",
                evidence={"domain": domain}, confidence=0.6,
                tags=["web", "ct"], defense_ref="D3-DNRA",
            )]
        subdomains: set[str] = set()
        newest: Optional[datetime] = None
        oldest: Optional[datetime] = None
        for entry in entries:
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.").lower()
                if name and name != domain:
                    subdomains.add(name)
            issued = _parse_crtsh_date(entry.get("not_before"))
            if issued and (newest is None or issued > newest):
                newest = issued
            if issued and (oldest is None or issued < oldest):
                oldest = issued
        out = [self._first_cert_age(domain, oldest)] if age and oldest else []
        recent = newest is not None and (datetime.now(timezone.utc) - newest).days <= _RECENT_CERT_DAYS
        if recent:
            return out + [self.finding(
                id="WEB_CT_RECENT", severity=Severity.MEDIUM,
                title=f"Chứng chỉ bảo mật của {domain} vừa mới cấp",
                description=(
                    f"A certificate for '{domain}' was issued on {newest.date().isoformat()} — "
                    "fresh certificates often accompany just-stood-up phishing pages."
                ),
                evidence={
                    "domain": domain, "newest_cert": newest.isoformat(),
                    "subdomains": sorted(subdomains)[:20],
                },
                confidence=0.6, tags=["web", "ct", "certificate"],
                attack_technique="T1566.002", defense_ref="D3-DNRA",
            )]
        return out + [self.finding(
            id="WEB_CT_HISTORY", severity=Severity.INFO,
            title=f"Certificate Transparency history for {domain}",
            description=f"crt.sh lists {len(entries)} CT entries and {len(subdomains)} subdomains.",
            evidence={"domain": domain, "subdomains": sorted(subdomains)[:20]},
            confidence=1.0, tags=["web", "ct"], defense_ref="D3-DNRA",
        )]

    def _first_cert_age(self, domain: str, first: datetime) -> Finding:
        age_days = (datetime.now(timezone.utc) - first).days
        evidence = {"domain": domain, "registered": first.isoformat(), "age_days": age_days, "source": "crt.sh"}
        if age_days < _YOUNG_DOMAIN_DAYS:
            return self.finding(
                id="WEB_DOMAIN_YOUNG", severity=Severity.MEDIUM,
                title=f"Tên miền '{domain}' mới có chứng chỉ bảo mật đầu tiên {age_days} ngày trước",
                description=(
                    f"No registration date (RDAP has none for this TLD); the first certificate for '{domain}' "
                    f"was issued {first.date().isoformat()}. The domain may be older, but a site this new is a risk sign."
                ),
                evidence=evidence, confidence=0.6, tags=["web", "ct", "domain-age"],
                attack_technique="T1566.002", defense_ref="D3-DNRA",
            )
        return self.finding(
            id="WEB_DOMAIN_AGE", severity=Severity.INFO,
            title=f"Domain '{domain}' has had certificates for {age_days} days",
            description=f"First certificate {first.date().isoformat()} ({age_days}d ago): the domain is at least that old.",
            evidence=evidence, confidence=1.0, tags=["web", "ct", "domain-age"], defense_ref="D3-DNRA",
        )

    # ------------------------------------------------------------------ #
    # TLS certificate via stdlib ssl
    # ------------------------------------------------------------------ #
    def _tls_findings(self, host: str, cfg) -> list[Finding]:
        # SSRF guard: never open a TLS socket to a private/internal address.
        resolved = self._safe_resolve(host)
        if resolved is None:
            return [self.finding(
                id="WEB_TLS_SKIPPED", severity=Severity.INFO,
                title=f"TLS check skipped for {host}",
                description="Host did not resolve to a public address (or resolution failed).",
                evidence={"host": host}, confidence=0.6, tags=["web", "tls"],
            )]
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443), timeout=cfg.request_timeout) as sock:
                peer_ip = sock.getpeername()[0]
                if is_private_ip(peer_ip):
                    return [self._ssrf_blocked(host, peer_ip)]
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
        except Exception as exc:  # noqa: BLE001
            return [self._probe_failed("TLS", host, exc)]
        not_before = _parse_cert_date(cert.get("notBefore"))
        not_after = _parse_cert_date(cert.get("notAfter"))
        issuer = _flatten_cert_name(cert.get("issuer"))
        sans = [v for (t, v) in cert.get("subjectAltName", ()) if t == "DNS"]
        recent = not_before is not None and (datetime.now(timezone.utc) - not_before).days <= _RECENT_CERT_DAYS
        sev = Severity.LOW if recent else Severity.INFO
        fid = "WEB_TLS_RECENT" if recent else "WEB_TLS_CERT"
        desc = f"Issuer: {issuer or 'unknown'}."
        if recent:
            desc += f" Certificate issued {not_before.date().isoformat()} — very recent."
        return [self.finding(
            id=fid, severity=sev, title=f"TLS certificate for {host}", description=desc,
            evidence={
                "host": host, "issuer": issuer,
                "not_before": not_before.isoformat() if not_before else None,
                "not_after": not_after.isoformat() if not_after else None,
                "san": sans[:20],
            },
            confidence=0.7 if recent else 1.0, tags=["web", "tls", "certificate"],
            defense_ref="D3-DNRA",
        )]

    # ------------------------------------------------------------------ #
    # SAFE static fetch (no JS, no form submit, per-hop SSRF guard, size cap)
    # ------------------------------------------------------------------ #
    def _fetch_findings(self, href: str, host: str, cfg) -> list[Finding]:
        final_url, html, err = self._safe_fetch(href, cfg)
        if err is not None:
            return [self.finding(
                id="WEB_FETCH_FAILED", severity=Severity.INFO,
                title=f"Static page fetch failed for {host}",
                description=f"Could not safely retrieve the page: {err}. Not treated as clean.",
                evidence={"href": defang(href), "error": err}, confidence=0.6,
                tags=["web", "fetch", "degraded"], defense_ref="D3-URLA",
            )]
        out: list[Finding] = []
        page_host = _host_of(final_url) or host
        if detect_credential_form(html):
            out.append(self.finding(
                id="WEB_CREDENTIAL_FORM", severity=Severity.HIGH,
                title=f"Trang {page_host} có ô đòi nhập mật khẩu",
                description=(
                    "The page hosts a login/password form. On a link arriving via message, "
                    "this is a classic credential-phishing landing page."
                ),
                evidence={"href": defang(final_url)}, confidence=0.8,
                recommendation="Do not enter credentials. Report the URL.",
                tags=["web", "fetch", "credential-form"],
                attack_technique="T1566.002", defense_ref="D3-URLA",
            ))
        for action in _form_actions(html):
            if is_external_action(action, page_host):
                out.append(self.finding(
                    id="WEB_EXTERNAL_FORM_ACTION", severity=Severity.HIGH,
                    title=f"Biểu mẫu trên {page_host} gửi dữ liệu sang tên miền khác",
                    description=(
                        f"A form posts to '{_host_of(action)}', a different registrable domain "
                        "than the page — data typed here leaves for a third party."
                    ),
                    evidence={"page": defang(final_url), "action": defang(action)},
                    confidence=0.8, tags=["web", "fetch", "form-action"],
                    attack_technique="T1566.002", defense_ref="D3-URLA",
                ))
                break
        if _OBFUSCATED_JS_RE.search(html):
            out.append(self.finding(
                id="WEB_OBFUSCATED_JS", severity=Severity.MEDIUM,
                title=f"Trang {page_host} có mã JavaScript bị làm rối",
                description=(
                    "The page contains packed/base64/hex-encoded JavaScript. Obfuscation is "
                    "commonly used to hide credential exfiltration or redirect logic."
                ),
                evidence={"href": defang(final_url)}, confidence=0.6,
                tags=["web", "fetch", "obfuscation"],
                attack_technique="T1566.002", defense_ref="D3-URLA",
            ))
        if not out:
            out.append(self.finding(
                id="WEB_FETCH_OK", severity=Severity.INFO,
                title=f"Static page fetched for {page_host}",
                description="Page retrieved safely (no JS executed); no credential form detected.",
                evidence={"href": defang(final_url), "bytes": len(html)}, confidence=1.0,
                tags=["web", "fetch"], defense_ref="D3-URLA",
            ))
        return out

    def _safe_fetch(self, href: str, cfg) -> tuple[str, str, Optional[str]]:
        """Fetch bytes with a manual, per-hop SSRF-guarded redirect chain and a size cap.

        Returns ``(final_url, html_text, error)``. Never executes JS and never submits a form.
        """
        current = href
        for _hop in range(cfg.max_redirects + 1):
            host = _host_of(current)
            if not host:
                return current, "", "unparseable URL"
            if self._safe_resolve(host) is None:
                return current, "", f"host {host} did not resolve to a public address"
            try:
                resp = http_get(
                    current, timeout=cfg.request_timeout, stream=True, allow_redirects=False,
                    headers={"User-Agent": cfg.user_agent},
                )
            except Exception as exc:  # noqa: BLE001
                return current, "", f"{type(exc).__name__}"
            # Re-validate the ACTUAL peer IP we connected to (stream=True hasn't read the body
            # yet). requests re-resolves the hostname itself, so the pre-fetch _safe_resolve check
            # is TOCTOU/DNS-rebind-bypassable; checking the live socket peer closes that window.
            peer = _peer_ip(resp)
            if peer and is_private_ip(peer):
                resp.close()
                return current, "", f"connection resolved to a private address ({peer})"
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    return current, "", "redirect without Location"
                current = requests.compat.urljoin(current, location)
                continue
            # Terminal response: read at most max_fetch_bytes, then stop.
            chunks: list[bytes] = []
            total = 0
            try:
                for chunk in resp.iter_content(chunk_size=16384):
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= cfg.max_fetch_bytes:
                        break
            except Exception as exc:  # noqa: BLE001
                return current, "", f"read error: {type(exc).__name__}"
            finally:
                resp.close()
            body = b"".join(chunks)[: cfg.max_fetch_bytes]
            return current, body.decode("utf-8", "replace"), None
        return current, "", "too many redirects"

    def _safe_resolve(self, host: str) -> Optional[list[str]]:
        """Resolve a host to public IPs, or None if it is private/internal or unresolvable.

        Central SSRF guard: any resolved address that is private/loopback/link-local/reserved
        disqualifies the whole host, so we never connect to internal infrastructure.
        """
        if is_ip(host):
            return None if is_private_ip(host) else [host]
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:  # noqa: BLE001
            return None
        addrs = {info[4][0] for info in infos}
        if not addrs or any(is_private_ip(a) for a in addrs):
            return None
        return sorted(addrs)

    # ------------------------------------------------------------------ #
    # Finding construction / helpers
    # ------------------------------------------------------------------ #
    def _skip(self, *, id: str, title: str, description: str, evidence: dict[str, Any]) -> Finding:
        return self.finding(
            id=id, severity=Severity.INFO, title=title, description=description,
            evidence=evidence, confidence=1.0, tags=["web", "degraded"], defense_ref="D3-URLA",
        )

    def _probe_failed(self, probe: str, target: str, exc: Any) -> Finding:
        reason = exc if isinstance(exc, str) else type(exc).__name__
        return self.finding(
            id="WEB_FETCH_FAILED", severity=Severity.INFO,
            title=f"{probe} probe failed for {target}",
            description=f"{probe} did not respond ({reason}); result unknown, not clean.",
            evidence={"target": target, "probe": probe, "error": str(reason)},
            confidence=0.6, tags=["web", "degraded", probe.lower()], defense_ref="D3-DNRA",
        )

    def _ssrf_blocked(self, host: str, ip: str) -> Finding:
        return self.finding(
            id="WEB_FETCH_FAILED", severity=Severity.INFO,
            title=f"Refused to connect to internal address for {host}",
            description=f"{host} resolved to private/internal {ip}; connection refused (SSRF guard).",
            evidence={"host": host, "ip": ip}, confidence=1.0,
            tags=["web", "ssrf", "degraded"], defense_ref="D3-URLA",
        )


# --------------------------------------------------------------------------- #
# Date parsing (module-level, pure)
# --------------------------------------------------------------------------- #
def _rdap_registration_date(data: dict) -> Optional[datetime]:
    events = data.get("events") if isinstance(data, dict) else None
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() in ("registration", "registered"):
            return _parse_iso(event.get("eventDate"))
    return None


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _parse_crtsh_date(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return _parse_iso(value)


def _parse_cert_date(value: Any) -> Optional[datetime]:
    """Parse an OpenSSL cert date like ``'Jun  1 12:00:00 2025 GMT'``."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _flatten_cert_name(name: Any) -> Optional[str]:
    """Flatten the stdlib nested-tuple cert name into ``k=v, k=v``."""
    if not name:
        return None
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) or None


def _form_actions(html: str) -> list[str]:
    """Extract every ``action`` attribute from ``<form>`` tags (string scan, no parser)."""
    out: list[str] = []
    for tag in _FORM_RE.findall(html or ""):
        m = _ACTION_RE.search(tag)
        if m:
            out.append(m.group(1))
    return out


_DROP = re.compile(r"<(script|style|noscript|svg|template|head)\b.*?</\1\s*>", re.S | re.I)
_META = re.compile(r"<meta\b[^>]*(?:name|property)=[\"'](?:og:title|og:description|description)[\"'][^>]*>", re.I)
_CONTENT = re.compile(r"content=[\"']([^\"']*)", re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_BREAK = re.compile(r"</?(?:p|div|br|li|h[1-6]|tr|section|article|header|footer)\b[^>]*>", re.I)


_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_TARGET = re.compile(r"\]\(\s*(https?://[^)\s]+)")
_HREF = re.compile(r"""<(?:a|form|iframe)\b[^>]*?\b(?:href|action|src)\s*=\s*["']([^"']+)""", re.I)
_COMMON_SITES = frozenset({
    "facebook.com", "fb.com", "fb.me", "messenger.com", "instagram.com", "youtube.com", "youtu.be",
    "tiktok.com", "twitter.com", "x.com", "linkedin.com", "pinterest.com", "zalo.me", "google.com",
    "apple.com", "gstatic.com", "googleapis.com", "googletagmanager.com", "cloudflare.com",
    "w3.org", "schema.org", "jsdelivr.net",
})
_MAX_PAGE_LINKS = 5


def page_links(page_url: str, targets) -> list[str]:
    own_host = _host_of(page_url) or ""
    own = registered_domain(own_host) or own_host
    found: dict[str, str] = {}
    for raw in targets:
        url = requests.compat.urljoin(page_url, _html.unescape(raw.strip()))
        host = _host_of(url) if url.startswith(("http://", "https://")) else None
        domain = (registered_domain(host) or host) if host else None
        if domain and domain != own and domain not in _COMMON_SITES and domain not in found:
            found[domain] = url
    return list(found.values())[:_MAX_PAGE_LINKS]


def _with_links(text: str, page_url: str, targets, limit: int) -> Optional[str]:
    links = page_links(page_url, targets)
    body = text[:limit]
    if links:
        body += "\n\nLiên kết ra ngoài trong trang:\n" + "\n".join(links)
    return body or None


def _keep(line: str) -> bool:
    return len(line) >= 12 or len(line.split()) >= 2


_JINA_MAX_BYTES = 200_000


def reader_text(href: str, config: Config, limit: int = 8000) -> Optional[str]:
    host = _host_of(href)
    if not host or WebLiveAnalyzer()._safe_resolve(host) is None:
        return None
    cache_key = f"{limit}:{href}"
    cached = cache_get(config, "jina_reader", cache_key)
    if isinstance(cached, str) and cached:
        return cached
    key = os.environ.get("JINA_API_KEY")
    headers = {"X-Retain-Images": "none", **({"Authorization": f"Bearer {key}"} if key else {})}
    resp = None
    try:
        resp = http_get(f"https://r.jina.ai/{href}", timeout=30, stream=True, headers=headers)
        if resp.status_code != 200:
            return None
        if hasattr(resp, "iter_content"):
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= _JINA_MAX_BYTES:
                    break
            raw = b"".join(chunks)[:_JINA_MAX_BYTES].decode("utf-8", "replace")
        else:
            raw = (getattr(resp, "text", "") or "")[:_JINA_MAX_BYTES]
    except Exception:  # noqa: BLE001
        return None
    finally:
        if resp is not None and hasattr(resp, "close"):
            resp.close()
    md = raw.split("Markdown Content:", 1)
    title = next((x[6:].strip() for x in md[0].splitlines() if x.startswith("Title:")), "")
    no_images = _MD_IMAGE.sub("", md[-1])
    body = _MD_LINK.sub(r"\1", no_images)
    lines = [" ".join(x.strip(" #*>-|").split()) for x in [title, *body.splitlines()]]
    text = "\n".join(dict.fromkeys(x for x in lines if x and _keep(x)))
    out = _with_links(text, href, _MD_TARGET.findall(no_images), limit)
    if out:
        cache_set(config, "jina_reader", cache_key, out, ttl_seconds=1800.0)
    return out


def page_text(href: str, config: Config, limit: int = 8000) -> Optional[str]:
    if not (config.web_live.allow_network or config.assistant.allow_network):
        return None
    final, html, err = WebLiveAnalyzer()._safe_fetch(href, config.web_live)
    static = None if err or not html else _static_text(html, limit)
    if static and len(static) >= 200:
        return _with_links(static, final, _HREF.findall(html), limit)
    return reader_text(href, config, limit) or static


def _static_text(html: str, limit: int) -> Optional[str]:
    head = [m.group(1) for m in _TITLE.finditer(html)][:1]
    head += [c.group(1) for m in _META.finditer(html) if (c := _CONTENT.search(m.group(0)))]
    body = _BREAK.sub("\n", _DROP.sub(" ", html))
    body = re.sub(r"<[^>]+>", " ", body)
    lines = [" ".join(_html.unescape(x).split()) for x in [*head, *body.splitlines()]]
    text = "\n".join(dict.fromkeys(x for x in lines if x))
    return text[:limit] or None
