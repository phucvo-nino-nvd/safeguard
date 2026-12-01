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
from urllib3.util import parse_url

from common import runtime as _runtime
from common.runtime import cache_get, cache_set, http_get

_ORIG_HTTP_GET = http_get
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


def _authority_has_backslash(v: str) -> bool:
    if "://" in v:
        scheme, rest = v.split("://", 1)
        if "\\" in scheme:
            return True
    elif v.startswith("//"):
        rest = v[2:]
    else:
        rest = v
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return "\\" in authority


def _host_of(value: Optional[str]) -> Optional[str]:
    """Best-effort host for a URL or bare host string, lowercased, no port."""
    if not value:
        return None
    v = value.strip()
    if not v or _authority_has_backslash(v):
        return None
    if "://" not in v and not v.startswith("//"):
        if v.startswith("/"):
            return None
        v = "//" + v
    try:
        u = parse_url(v)
    except Exception:  # noqa: BLE001
        return None
    if u.auth is not None or not u.host:
        return None
    rest = v.split("://", 1)[-1] if "://" in v else v.lstrip("/")
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "@" in authority:
        return None
    return u.host.lower().strip("[]") or None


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
                title="Bỏ qua kiểm tra trực tuyến (đang tắt mạng)",
                description=(
                    "Mọi kết nối của bước kiểm tra trực tuyến đang tắt. Bật web_live.allow_network để kiểm tra DNS, tuổi tên miền (RDAP, crt.sh), chứng chỉ TLS và nội dung trang."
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
        allow_fetch = _web_fetch_allowed(config)
        with ThreadPoolExecutor(max_workers=6) as pool:
            for part in pool.map(lambda t: self._host_findings(*t, cfg, allow_fetch=allow_fetch), targets):
                out.extend(part)
        for domain in email_domains(artifact.emails):
            if domain in seen_hosts:
                continue
            seen_hosts.add(domain)
            out.extend(self._age_findings(domain, cfg))
        return out

    def _host_findings(self, href: str, host: str, cfg, *, allow_fetch: Optional[bool] = None) -> list[Finding]:
        out = self._redirect_findings(href)
        if is_ip(host):
            return out
        domain = registered_domain(host) or host
        if cfg.enable_dns:
            out.extend(self._dns_findings(domain))
        out.extend(self._age_findings(domain, cfg))
        if cfg.enable_tls:
            out.extend(self._tls_findings(host, cfg))
        can_fetch = cfg.enable_fetch if allow_fetch is None else allow_fetch
        if can_fetch:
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
                "Trong link có tham số chứa một địa chỉ đích khác (mã hóa base64 hoặc URL). Link nhìn thấy đang che nơi bạn thật sự sẽ tới khi bấm."
            ),
            evidence={"href": defang(href), "decoded": [defang(d) for d in decoded]},
            confidence=0.7, recommendation="Coi địa chỉ đã giải mã là đích thật.",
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
                title="Bỏ qua kiểm tra DNS (chưa cài dnspython)",
                description="Cài dnspython để tra bản ghi A, AAAA, MX, NS, TXT của địa chỉ đích.",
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
                title=f"Không tìm thấy bản ghi DNS nào cho {domain}",
                description="Tên miền đích không có bản ghi A, AAAA, MX, NS hay TXT nào.",
                evidence={"domain": domain}, confidence=0.6,
                tags=["web", "dns"], defense_ref="D3-DNRA",
            )]
        return [self.finding(
            id="WEB_DNS_RESOLVED", severity=Severity.INFO,
            title=f"Bản ghi DNS của {domain}",
            description="Các bản ghi DNS hiện tại của địa chỉ đích (để tham khảo, không phải kết luận).",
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
                title=f"RDAP không có dữ liệu cho {domain}",
                description=f"RDAP trả về HTTP {resp.status_code}; chưa rõ tuổi tên miền (không có nghĩa là sạch).",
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
                title=f"RDAP không có ngày đăng ký của {domain}",
                description="RDAP không ghi ngày đăng ký; chưa rõ tuổi tên miền (không coi là sạch).",
                evidence={"domain": domain}, confidence=0.6,
                tags=["web", "rdap"], defense_ref="D3-DNRA",
            )]
        age_days = (datetime.now(timezone.utc) - reg).days
        if age_days < _YOUNG_DOMAIN_DAYS:
            return [self.finding(
                id="WEB_DOMAIN_YOUNG", severity=Severity.HIGH,
                title=f"Tên miền '{domain}' mới đăng ký {age_days} ngày",
                description=(
                    f"'{domain}' mới đăng ký ngày {reg.date().isoformat()} ({age_days} ngày trước). Tên miền mới đăng ký là đặc trưng của trang lừa đảo."
                ),
                evidence={"domain": domain, "registered": reg.isoformat(), "age_days": age_days},
                confidence=0.85, recommendation="Coi mọi link tới tên miền này là nguy hiểm.",
                tags=["web", "rdap", "domain-age"],
                attack_technique="T1566.002", defense_ref="D3-DNRA",
            )]
        return [self.finding(
            id="WEB_DOMAIN_AGE", severity=Severity.INFO,
            title=f"Tuổi tên miền đích '{domain}': {age_days} ngày",
            description=f"'{domain}' đăng ký ngày {reg.date().isoformat()} ({age_days} ngày trước).",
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
                title=f"Không có lịch sử chứng chỉ nào cho {domain}",
                description="crt.sh không có bản ghi chứng chỉ nào (chỉ để tham khảo; không thấy không có nghĩa là an toàn).",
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
                    f"Chứng chỉ của '{domain}' mới cấp ngày {newest.date().isoformat()}. Chứng chỉ mới thường đi kèm trang lừa đảo vừa dựng."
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
            title=f"Lịch sử chứng chỉ của {domain}",
            description=f"crt.sh có {len(entries)} bản ghi chứng chỉ và {len(subdomains)} tên miền phụ.",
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
                    f"Không có ngày đăng ký (RDAP không có dữ liệu cho đuôi tên miền này); chứng chỉ đầu tiên của '{domain}' cấp ngày {first.date().isoformat()}. Tên miền có thể cũ hơn, nhưng trang mới như vậy là dấu hiệu rủi ro."
                ),
                evidence=evidence, confidence=0.6, tags=["web", "ct", "domain-age"],
                attack_technique="T1566.002", defense_ref="D3-DNRA",
            )
        return self.finding(
            id="WEB_DOMAIN_AGE", severity=Severity.INFO,
            title=f"Tên miền '{domain}' đã có chứng chỉ bảo mật được {age_days} ngày",
            description=f"Chứng chỉ đầu tiên cấp ngày {first.date().isoformat()} ({age_days} ngày trước): tên miền ít nhất đã tồn tại chừng đó.",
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
                title=f"Bỏ qua kiểm tra chứng chỉ của {host}",
                description="Địa chỉ không trỏ tới IP công khai (hoặc tra cứu thất bại).",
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
        desc = f"Đơn vị cấp: {issuer or 'không rõ'}."
        if recent:
            desc += f" Chứng chỉ mới cấp ngày {not_before.date().isoformat()} — rất mới."
        return [self.finding(
            id=fid, severity=sev, title=f"Chứng chỉ bảo mật của {host}", description=desc,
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
                title=f"Không tải được trang {host}",
                description=f"Không tải trang một cách an toàn được: {err}. Không coi là sạch.",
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
                    "Trang có form đăng nhập hoặc nhập mật khẩu. Với link được gửi qua tin nhắn, đây là kiểu trang lừa lấy tài khoản kinh điển."
                ),
                evidence={"href": defang(final_url)}, confidence=0.8,
                recommendation="Đừng nhập thông tin đăng nhập. Báo cáo link này.",
                tags=["web", "fetch", "credential-form"],
                attack_technique="T1566.002", defense_ref="D3-URLA",
            ))
        for action in _form_actions(html):
            if is_external_action(action, page_host):
                out.append(self.finding(
                    id="WEB_EXTERNAL_FORM_ACTION", severity=Severity.HIGH,
                    title=f"Biểu mẫu trên {page_host} gửi dữ liệu sang tên miền khác",
                    description=(
                        f"Form gửi dữ liệu tới '{_host_of(action)}', khác tên miền với trang. Thông tin bạn nhập ở đây sẽ bị gửi cho bên thứ ba."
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
                    "Trang chứa JavaScript bị mã hóa, làm rối (packed, base64, hex). Làm rối code thường để giấu việc gửi trộm thông tin đăng nhập hoặc chuyển hướng."
                ),
                evidence={"href": defang(final_url)}, confidence=0.6,
                tags=["web", "fetch", "obfuscation"],
                attack_technique="T1566.002", defense_ref="D3-URLA",
            ))
        if not out:
            out.append(self.finding(
                id="WEB_FETCH_OK", severity=Severity.INFO,
                title=f"Đã tải trang {page_host}",
                description="Tải trang an toàn (không chạy JavaScript); không thấy form đăng nhập.",
                evidence={"href": defang(final_url), "bytes": len(html)}, confidence=1.0,
                tags=["web", "fetch"], defense_ref="D3-URLA",
            ))
        return out

    def _safe_fetch(self, href: str, cfg) -> tuple[str, str, Optional[str]]:
        final, body, err = self._safe_fetch_bytes(href, cfg)
        return final, body.decode("utf-8", "replace"), err

    def _safe_fetch_bytes(self, href: str, cfg) -> tuple[str, bytes, Optional[str]]:
        """Fetch bytes with a manual, per-hop SSRF-guarded redirect chain and a size cap.

        Returns ``(final_url, html_text, error)``. Never executes JS and never submits a form.
        """
        current = href
        for _hop in range(cfg.max_redirects + 1):
            if not current or "\\" in current:
                return current, b"", "invalid URL"
            try:
                u = parse_url(current)
            except Exception:  # noqa: BLE001
                return current, b"", "unparseable URL"
            scheme = (u.scheme or "").lower()
            if scheme not in ("http", "https"):
                return current, b"", f"unsupported scheme: {scheme or 'none'}"
            if u.auth is not None:
                return current, b"", "embedded credentials not allowed"
            if u.port not in (None, 80, 443):
                return current, b"", f"disallowed port: {u.port}"
            host = _host_of(current)
            if not host:
                return current, b"", "unparseable URL"
            if self._safe_resolve(host) is None:
                return current, b"", f"host {host} did not resolve to a public address"
            ephemeral_sess: Optional[requests.Session] = None
            try:
                if http_get is not _ORIG_HTTP_GET or requests.get is not _runtime._ORIG_GET:
                    resp = http_get(
                        current, timeout=cfg.request_timeout, stream=True, allow_redirects=False,
                        headers={"User-Agent": cfg.user_agent},
                    )
                else:
                    ephemeral_sess = requests.Session()
                    ephemeral_sess.trust_env = False
                    resp = ephemeral_sess.get(
                        current, timeout=cfg.request_timeout, stream=True, allow_redirects=False,
                        headers={"User-Agent": cfg.user_agent},
                    )
            except Exception as exc:  # noqa: BLE001
                if ephemeral_sess is not None:
                    ephemeral_sess.close()
                return current, b"", f"{type(exc).__name__}"
            # Re-validate the ACTUAL peer IP we connected to (stream=True hasn't read the body
            # yet). requests re-resolves the hostname itself, so the pre-fetch _safe_resolve check
            # is TOCTOU/DNS-rebind-bypassable; checking the live socket peer closes that window.
            peer = _peer_ip(resp)
            if peer and is_private_ip(peer):
                resp.close()
                if ephemeral_sess is not None:
                    ephemeral_sess.close()
                return current, b"", f"connection resolved to a private address ({peer})"
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                resp.close()
                if ephemeral_sess is not None:
                    ephemeral_sess.close()
                if not location:
                    return current, b"", "redirect without Location"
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
                return current, b"", f"read error: {type(exc).__name__}"
            finally:
                resp.close()
                if ephemeral_sess is not None:
                    ephemeral_sess.close()
            return current, b"".join(chunks)[: cfg.max_fetch_bytes], None
        return current, b"", "too many redirects"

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
            title=f"Kiểm tra {probe} cho {target} thất bại",
            description=f"{probe} không phản hồi ({reason}); chưa rõ kết quả, không có nghĩa là sạch.",
            evidence={"target": target, "probe": probe, "error": str(reason)},
            confidence=0.6, tags=["web", "degraded", probe.lower()], defense_ref="D3-DNRA",
        )

    def _ssrf_blocked(self, host: str, ip: str) -> Finding:
        return self.finding(
            id="WEB_FETCH_FAILED", severity=Severity.INFO,
            title=f"Từ chối kết nối tới địa chỉ nội bộ của {host}",
            description=f"{host} trỏ tới địa chỉ nội bộ {ip}; đã từ chối kết nối để chống tấn công.",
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
_MD_IMAGE_SRC = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]+)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_TARGET = re.compile(r"\]\(\s*(https?://[^)\s]+)")
_HREF = re.compile(r"""<(?:a|form|iframe)\b[^>]*?\b(?:href|action|src)\s*=\s*["']([^"']+)""", re.I)
_IMG_SRC = re.compile(r"""<img\b[^>]*?\b(?:data-src|src)\s*=\s*["']([^"']+)""", re.I)
_SKIP_IMAGE = re.compile(r"logo|icon|sprite|avatar|emoji|pixel|placeholder|blank|loading|\.svg|\.gif", re.I)
_COMMON_SITES = frozenset({
    "facebook.com", "fb.com", "fb.me", "messenger.com", "instagram.com", "youtube.com", "youtu.be",
    "tiktok.com", "twitter.com", "x.com", "linkedin.com", "pinterest.com", "zalo.me", "google.com",
    "apple.com", "gstatic.com", "googleapis.com", "googletagmanager.com", "cloudflare.com",
    "w3.org", "schema.org", "jsdelivr.net", "recaptcha.net", "googleusercontent.com", "ggpht.com",
    "goo.gl", "google.com.vn", "doubleclick.net", "googlesyndication.com", "gravatar.com", "wp.com",
})
_MAX_PAGE_LINKS = 5
_MAX_PAGE_IMAGES = 3
_JINA_MAX_BYTES = 200_000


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


def page_images(page_url: str, sources) -> list[str]:
    found: list[str] = []
    for raw in sources:
        url = requests.compat.urljoin(page_url, _html.unescape(raw.strip()))
        if url.startswith(("http://", "https://")) and not _SKIP_IMAGE.search(url) and url not in found:
            found.append(url)
    return found[:_MAX_PAGE_IMAGES]


def _keep(line: str) -> bool:
    return len(line) >= 12 or len(line.split()) >= 2


_POLICY_DENIED_PREFIXES = (
    "invalid URL",
    "unparseable URL",
    "unsupported scheme",
    "embedded credentials",
    "disallowed port",
    "host ",
    "connection resolved to a private address",
)


def _is_policy_denied(err: Optional[str]) -> bool:
    return bool(err) and err.startswith(_POLICY_DENIED_PREFIXES)


def _web_fetch_allowed(config: Config) -> bool:
    return bool(
        (config.web_live.allow_network or config.assistant.allow_network)
        and config.assistant.allow_web_fetch
        and config.web_live.enable_fetch
    )


def _jina_raw(href: str, config: Config) -> Optional[str]:
    if not _web_fetch_allowed(config):
        return None
    if not href or "\\" in href:
        return None
    try:
        u = parse_url(href)
    except Exception:  # noqa: BLE001
        return None
    if (u.scheme or "").lower() not in ("http", "https") or u.auth is not None or u.port not in (None, 80, 443):
        return None
    host = _host_of(href)
    if not host or WebLiveAnalyzer()._safe_resolve(host) is None:
        return None
    cached = cache_get(config, "jina_raw", href)
    if isinstance(cached, str) and cached:
        return cached
    key = os.environ.get("JINA_API_KEY")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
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
    if raw:
        cache_set(config, "jina_raw", href, raw, ttl_seconds=1800.0)
    return raw or None


def _md_parts(raw: str) -> tuple[str, list[str], list[str]]:
    md = raw.split("Markdown Content:", 1)
    title = next((x[6:].strip() for x in md[0].splitlines() if x.startswith("Title:")), "")
    images = _MD_IMAGE_SRC.findall(md[-1])
    no_images = _MD_IMAGE.sub("", md[-1])
    body = _MD_LINK.sub(r"\1", no_images)
    lines = [" ".join(x.strip(" #*>-|").split()) for x in [title, *body.splitlines()]]
    return "\n".join(dict.fromkeys(x for x in lines if x and _keep(x))), _MD_TARGET.findall(no_images), images


def _html_parts(html: str) -> tuple[str, list[str], list[str]]:
    return _static_text(html, len(html)) or "", _HREF.findall(html), _IMG_SRC.findall(html)


def read_page(href: str, config: Config) -> Optional[dict]:
    if not _web_fetch_allowed(config):
        return None
    final, html, err = WebLiveAnalyzer()._safe_fetch(href, config.web_live)
    if _is_policy_denied(err):
        return None
    text, links, images = _html_parts(html) if html and not err else ("", [], [])
    if len(text) < 200 and (raw := _jina_raw(href, config)):
        md_text, md_links, md_images = _md_parts(raw)
        text, links, images = max(text, md_text, key=len), links + md_links, images + md_images
    if not text:
        return None
    return {"url": final, "text": text, "links": page_links(final, links), "images": page_images(final, images)}


def page_text(href: str, config: Config, limit: int = 8000) -> Optional[str]:
    page = read_page(href, config)
    if not page:
        return None
    body = page["text"][:limit]
    if page["links"]:
        body += "\n\nLiên kết ra ngoài trong trang:\n" + "\n".join(page["links"])
    return body


def _static_text(html: str, limit: int) -> Optional[str]:
    head = [m.group(1) for m in _TITLE.finditer(html)][:1]
    head += [c.group(1) for m in _META.finditer(html) if (c := _CONTENT.search(m.group(0)))]
    body = _BREAK.sub("\n", _DROP.sub(" ", html))
    body = re.sub(r"<[^>]+>", " ", body)
    lines = [" ".join(_html.unescape(x).split()) for x in [*head, *body.splitlines()]]
    text = "\n".join(dict.fromkeys(x for x in lines if x))
    return text[:limit] or None
