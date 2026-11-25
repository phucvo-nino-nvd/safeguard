"""URL forensics: score every link an email carries, with explainable reasons.

Links are where phishing cashes out — the victim clicks and lands on a
credential-capture page — so this analyzer's job is to explain *why* a link is
suspicious in terms a reviewer can trust, without ever touching the payload.

The highest-signal tells we score, in rough order of confidence:

* **href-vs-display mismatch** — the visible text says one host, the ``href``
  goes to a different registered domain. This is the classic tell and the whole
  reason :class:`~scop3.core.models.UrlItem` keeps ``href`` and ``display_text``
  separate.
* **brand-in-subdomain** — a known brand token appears in the *subdomain* labels
  of an unrelated registered domain (``paypal.com.secure-verify-desk.com`` puts
  ``paypal`` and ``com`` to the left of ``secure-verify-desk.com``). The eye reads
  left-to-right and stops at "paypal"; the browser only trusts the rightmost
  labels. That gap is the attack.
* **homoglyph / IDN / punycode** — a host whose ASCII *skeleton* collapses onto a
  brand (``paypа1.com`` -> ``paypal.com``) or that is punycode-encoded at all.
* **lookalike / typosquat** — the registered domain is a 1–2 edit away from a
  brand but not an exact match (``paypa1.com``, ``micros0ft.com``).
* **shorteners / wrappers** — the destination is hidden behind a known redirector;
  we can only see it with network egress, so we say so.
* **suspicious anatomy** — raw-IP hosts, ``user@`` userinfo in the authority,
  excessive subdomain depth, ``data:``/``mailto:`` schemes, non-standard ports,
  and percent/hex obfuscation.

**Redirect resolution never touches the payload, and validates every hop.** Static
analysis needs no network at all, so egress stays OFF unless *both*
``config.url.allow_network`` and ``config.url.resolve_redirects`` are set. Even then we
do **not** let ``requests`` follow redirects transparently — that would trust the
attacker-controlled ``Location`` header. Instead we walk the chain ourselves with
``allow_redirects=False`` and, *before each hop*, (1) require the host to be on
``host_allowlist`` when one is configured and (2) reject any host that resolves to a
private / loopback / link-local / reserved address. This blocks the SSRF path where an
allowlisted shortener 30x-redirects into an internal service or the cloud metadata
endpoint. HEAD asks only for response headers, so no HTML body is downloaded, no
JavaScript is fetched or executed, and nothing renders; we cap the chain
(``config.url.max_redirects``), enforce a timeout, and record only the final landing
host. WHOIS-age and TLS intelligence sit behind their own toggles and optional
dependencies; when those deps are absent we skip them with a single INFO note.

The analyzer is pure and read-only: it never mutates the artifact, and every
finding carries a **defanged** ``href`` so a rendered report can never surface a
live, clickable link.
"""

from __future__ import annotations

import re
import socket
from typing import Optional
from urllib.parse import urljoin, urlsplit

from backend.detectors.analyzers.base import BaseAnalyzer
from backend.core.config import Config
from backend.core.domains import (
    is_ip,
    is_private_ip,
    is_punycode,
    registered_domain,
    subdomain_labels,
)
from backend.detectors.schema import Category, Finding, Severity
from backend.intake.schema import EmailArtifact, UrlItem
from backend.core.textutils import ascii_skeleton, defang, levenshtein

# Schemes we treat as "not a normal web link" and flag on sight.
_ODD_SCHEMES = {"data", "javascript", "file", "vbscript"}
# Ports a browser reaches over http/https without the user noticing.
_STANDARD_PORTS = {"http": 80, "https": 443, "ftp": 21}
# Lure keywords that, inside a *registered domain* label, signal a throwaway
# credential/account-review property (not a brand, so lookalike rules miss them).
_LURE_TOKENS = (
    "secure", "verify", "account", "review", "update", "confirm", "login",
    "signin", "billing", "invoice", "support", "portal", "recover", "unlock",
    "alert", "service", "wallet",
)
_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


class UrlAnalyzer(BaseAnalyzer):
    """Score each URL for phishing tells with explainable, defanged evidence."""

    name = "url_analyzer"
    category = Category.URL

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        findings: list[Finding] = []
        brands = [b.lower() for b in config.brands]

        for url in self._dedupe(artifact.urls):
            findings.extend(self._score_url(url, brands, config))

        # Redirect resolution is a per-run capability, gated on explicit opt-in.
        findings.extend(self._resolve_redirects(artifact, config))
        return findings

    # ------------------------------------------------------------------ #
    # Dedup
    # ------------------------------------------------------------------ #
    @staticmethod
    def _dedupe(urls: list[UrlItem]) -> list[UrlItem]:
        """One entry per ``href``, preferring the variant that carries display text."""
        best: dict[str, UrlItem] = {}
        for u in urls:
            cur = best.get(u.href)
            if cur is None or (not cur.display_text and u.display_text):
                best[u.href] = u
        return list(best.values())

    # ------------------------------------------------------------------ #
    # Per-URL static scoring
    # ------------------------------------------------------------------ #
    def _score_url(self, url: UrlItem, brands: list[str], config: Config) -> list[Finding]:
        out: list[Finding] = []
        href = url.href
        fanged = defang(href)
        host = (url.host or "").lower() or None
        scheme = (url.scheme or "").lower() or None
        base_ev = {"href": fanged, "source": url.source}
        if url.display_text:
            base_ev["display_text"] = url.display_text

        # --- odd / dangerous schemes ---------------------------------- #
        if scheme in _ODD_SCHEMES:
            out.append(self.finding(
                id="URL_DANGEROUS_SCHEME",
                severity=Severity.MEDIUM,
                title=f"Link uses a non-web scheme ({scheme}:)",
                description=(
                    f"The link uses the '{scheme}:' scheme, which can smuggle inline "
                    "payloads or script rather than navigate to a page."
                ),
                evidence={**base_ev, "scheme": scheme},
                confidence=0.85,
                recommendation="Do not open. Inspect the inline payload in a sandbox.",
                tags=["url", "scheme", scheme],
                i18n_key="url.dangerous_scheme",
                i18n_params={"scheme": scheme},
            ))
            return out  # no host to reason about further

        if not host:
            return out  # mailto:/tel: and malformed links carry no host to score

        reg = registered_domain(host)
        skel = ascii_skeleton(host)
        reg_skel = ascii_skeleton(reg) if reg else None
        # Is the registered domain itself brand-owned (e.g. office365.com, amazon.com)?
        # If so, brand tokens under it are legitimate nesting (outlook.office365.com,
        # aws.amazon.com), not impersonation — suppress the brand-spoof heuristics.
        brand_owned = self._reg_is_brand_owned(reg, brands)

        # --- href vs displayed text mismatch -------------------------- #
        out.extend(self._display_mismatch(url, host, reg, base_ev))

        # --- brand-in-subdomain (credential capture) ------------------ #
        subs = [s.lower() for s in subdomain_labels(host)]
        matched_brands = [b for b in brands if b in subs]
        if matched_brands and reg and not brand_owned:
            out.append(self.finding(
                id="URL_BRAND_IN_SUBDOMAIN",
                severity=Severity.HIGH,
                title=f"Brand name '{matched_brands[0]}' hidden in the subdomain",
                description=(
                    f"'{matched_brands[0]}' appears as a subdomain label of the "
                    f"unrelated registered domain '{reg}'. The browser only trusts "
                    f"'{reg}'; the brand prefix is there to fool the human eye."
                ),
                evidence={**base_ev, "host": host, "registered_domain": reg,
                          "subdomain_labels": subs, "brands_matched": matched_brands},
                confidence=0.9,
                recommendation=f"Treat as a spoof of {matched_brands[0]}. Do not enter credentials.",
                tags=["url", "brand-spoof", "credential-capture", matched_brands[0]],
                i18n_key="url.brand_in_subdomain",
                i18n_params={"brand": matched_brands[0], "reg": reg},
            ))

        # --- punycode / IDN homoglyph --------------------------------- #
        if is_punycode(host):
            out.append(self.finding(
                id="URL_PUNYCODE_HOST",
                severity=Severity.MEDIUM,
                title="Punycode (IDN) host — possible homoglyph spoof",
                description=(
                    f"Host '{host}' is punycode-encoded (xn--). Internationalised "
                    "domain names are frequently used to register visual lookalikes "
                    "of brand domains."
                ),
                evidence={**base_ev, "host": host, "ascii_skeleton": skel},
                confidence=0.6,
                recommendation="Decode the IDN and compare it against the brand it imitates.",
                tags=["url", "idn", "punycode", "homoglyph"],
                i18n_key="url.punycode_host",
                i18n_params={"host": host},
            ))

        # Homoglyph skeleton that collapses onto a brand (paypа1.com -> paypal).
        if reg and reg_skel and reg_skel != reg and not brand_owned:
            hit = self._brand_from_skeleton(reg_skel, brands)
            if hit:
                out.append(self.finding(
                    id="URL_HOMOGLYPH_BRAND",
                    severity=Severity.HIGH,
                    title=f"Homoglyph host resolves to brand '{hit}'",
                    description=(
                        f"Registered domain '{reg}' contains confusable characters; "
                        f"its ASCII skeleton '{reg_skel}' matches the brand '{hit}'. "
                        "This is a visual impersonation of the real domain."
                    ),
                    evidence={**base_ev, "host": host, "registered_domain": reg,
                              "ascii_skeleton": reg_skel, "brand": hit},
                    confidence=0.85,
                    recommendation=f"Treat as a spoof of {hit}. Block and report.",
                    tags=["url", "homoglyph", "brand-spoof", hit],
                    i18n_key="url.homoglyph_brand",
                    i18n_params={"reg": reg, "reg_skel": reg_skel, "hit": hit},
                ))

        # --- lookalike / typosquat ------------------------------------ #
        if not brand_owned:
            out.extend(self._typosquat(reg, reg_skel, brands, base_ev, host))

        # --- shortener / wrapper -------------------------------------- #
        if reg and reg in {s.lower() for s in config.url.shorteners}:
            out.append(self.finding(
                id="URL_SHORTENER",
                severity=Severity.MEDIUM,
                title=f"Link hidden behind shortener '{reg}'",
                description=(
                    f"The destination is masked by the URL shortener '{reg}'. The real "
                    "landing page cannot be seen without following the redirect."
                ),
                evidence={**base_ev, "host": host, "shortener": reg},
                confidence=0.5,
                recommendation=(
                    "Enable safe redirect resolution (url.allow_network + "
                    "url.resolve_redirects) to reveal the destination."
                ),
                tags=["url", "shortener", "wrapper"],
                i18n_key="url.shortener",
                i18n_params={"reg": reg},
            ))

        # --- suspicious anatomy --------------------------------------- #
        out.extend(self._anatomy(url, host, subs, base_ev))

        # --- generic lure domain (no brand match, but throwaway smell) - #
        out.extend(self._lure_domain(reg, base_ev, host))

        return out

    # ------------------------------------------------------------------ #
    # Individual heuristics
    # ------------------------------------------------------------------ #
    def _display_mismatch(
        self, url: UrlItem, host: str, reg: Optional[str], base_ev: dict
    ) -> list[Finding]:
        """Flag when the visible text is itself a URL/host on a different domain."""
        text = (url.display_text or "").strip()
        if not text:
            return []
        disp_host = self._host_from_text(text)
        if not disp_host:
            return []
        disp_reg = registered_domain(disp_host)
        if not disp_reg or not reg or disp_reg == reg:
            return []
        return [self.finding(
            id="URL_DISPLAY_HREF_MISMATCH",
            severity=Severity.HIGH,
            title="Displayed link text points to a different domain than the href",
            description=(
                f"The link text reads '{disp_host}' (domain '{disp_reg}') but the href "
                f"actually goes to '{host}' (domain '{reg}'). The visible text is a decoy."
            ),
            evidence={**base_ev, "displayed_host": disp_host, "displayed_domain": disp_reg,
                      "href_host": host, "href_domain": reg},
            confidence=0.95,
            recommendation="Do not click. The link does not go where it claims.",
            tags=["url", "href-mismatch", "deception"],
            i18n_key="url.display_href_mismatch",
            i18n_params={"disp_host": disp_host, "disp_reg": disp_reg,
                         "host": host, "reg": reg},
        )]

    def _typosquat(
        self, reg: Optional[str], reg_skel: Optional[str],
        brands: list[str], base_ev: dict, host: str,
    ) -> list[Finding]:
        """Registered domain a 1–2 edits from a brand but not an exact match."""
        if not reg or not reg_skel:
            return []
        # Compare the domain's skeleton label against each brand's SKELETON (both sides
        # normalised) so a digit-bearing brand like 'office365' compares like-for-like.
        label = reg_skel.split(".")[0]
        for brand in brands:
            brand_skel = ascii_skeleton(brand)
            if label == brand_skel:
                return []  # exact skeleton match is not a typosquat here
            dist = levenshtein(label, brand_skel)
            if 1 <= dist <= 2 and abs(len(label) - len(brand_skel)) <= 2 and len(brand_skel) >= 4:
                return [self.finding(
                    id="URL_TYPOSQUAT",
                    severity=Severity.HIGH,
                    title=f"Domain looks like a typosquat of '{brand}'",
                    description=(
                        f"The domain label '{label}' is {dist} edit(s) from the brand "
                        f"'{brand}' — close enough to be a deliberate misspelling."
                    ),
                    evidence={**base_ev, "host": host, "registered_domain": reg,
                              "ascii_skeleton": reg_skel, "brand": brand,
                              "edit_distance": dist},
                    confidence=0.8,
                    recommendation=f"Verify against the real {brand} domain before trusting.",
                    tags=["url", "typosquat", "lookalike", brand],
                    i18n_key="url.typosquat",
                    i18n_params={"label": label, "dist": dist, "brand": brand},
                )]
        return []

    def _anatomy(
        self, url: UrlItem, host: str, subs: list[str], base_ev: dict
    ) -> list[Finding]:
        """Low/medium structural tells: IP host, userinfo, deep subdomains, ports, obfuscation."""
        out: list[Finding] = []
        href = url.href

        # Raw IP as host.
        bare = host.strip("[]")
        if is_ip(bare):
            priv = is_private_ip(bare)
            out.append(self.finding(
                id="URL_IP_HOST",
                severity=Severity.MEDIUM,
                title="Link points to a raw IP address",
                description=(
                    f"The host is a raw IP ({host}){' — a private/internal address' if priv else ''}. "
                    "Legitimate brands use named domains, not bare IPs."
                ),
                evidence={**base_ev, "host": host, "is_private": priv},
                confidence=0.6,
                recommendation="Do not trust bare-IP links from external senders.",
                tags=["url", "ip-host", *(["private-ip"] if priv else [])],
                i18n_key="url.ip_host_private" if priv else "url.ip_host",
                i18n_params={"host": host},
            ))

        # userinfo "@" in the authority: http://paypal.com@evil.com
        authority = self._authority(href)
        if authority and "@" in authority:
            userinfo = authority.rsplit("@", 1)[0]
            out.append(self.finding(
                id="URL_USERINFO_AUTHORITY",
                severity=Severity.HIGH,
                title="Link embeds userinfo before the real host",
                description=(
                    f"The authority contains '{userinfo}@' before the real host '{host}'. "
                    "Everything before the '@' is ignored by the browser and is used to "
                    "make the URL look like a trusted domain."
                ),
                evidence={**base_ev, "host": host, "userinfo": userinfo},
                confidence=0.85,
                recommendation="Read the host to the RIGHT of the '@'. This is a disguise.",
                tags=["url", "userinfo", "deception"],
                i18n_key="url.userinfo_authority",
                i18n_params={"userinfo": userinfo, "host": host},
            ))

        # Excessive subdomain depth.
        if len(subs) >= 4:
            out.append(self.finding(
                id="URL_EXCESSIVE_SUBDOMAINS",
                severity=Severity.LOW,
                title="Unusually deep subdomain chain",
                description=(
                    f"The host has {len(subs)} subdomain labels ({'.'.join(subs)}), a "
                    "pattern used to bury a hostile registered domain or pad brand names."
                ),
                evidence={**base_ev, "host": host, "subdomain_labels": subs},
                confidence=0.5,
                tags=["url", "subdomains"],
                i18n_key="url.excessive_subdomains",
                i18n_params={"count": len(subs), "labels": ".".join(subs)},
            ))

        # Non-standard port.
        port = self._port(href)
        scheme = (url.scheme or "").lower()
        if port is not None and _STANDARD_PORTS.get(scheme) != port:
            out.append(self.finding(
                id="URL_NONSTANDARD_PORT",
                severity=Severity.LOW,
                title=f"Link uses a non-standard port ({port})",
                description=(
                    f"The URL targets port {port} over {scheme or 'an unknown scheme'}, "
                    "unusual for a public brand endpoint."
                ),
                evidence={**base_ev, "host": host, "port": port, "scheme": scheme},
                confidence=0.45,
                tags=["url", "port"],
                i18n_key="url.nonstandard_port" if scheme else "url.nonstandard_port_no_scheme",
                i18n_params={"port": port, "scheme": scheme},
            ))

        # Percent/hex obfuscation in the host portion of the URL.
        if _PERCENT_HEX_RE.search(host):
            out.append(self.finding(
                id="URL_ENCODED_HOST",
                severity=Severity.MEDIUM,
                title="Percent-encoding inside the host",
                description=(
                    f"The host '{host}' contains percent-encoded bytes, a trick to "
                    "obscure the true destination from casual inspection."
                ),
                evidence={**base_ev, "host": host},
                confidence=0.6,
                tags=["url", "obfuscation", "encoding"],
                i18n_key="url.encoded_host",
                i18n_params={"host": host},
            ))
        return out

    def _lure_domain(self, reg: Optional[str], base_ev: dict, host: str) -> list[Finding]:
        """A registered domain built from account/verify-style lure keywords.

        Catches throwaway credential-capture properties that impersonate no
        specific brand (so lookalike rules stay silent), e.g. ``account-review-portal.co``.
        """
        if not reg:
            return []
        label = ascii_skeleton(reg).split(".")[0]
        tokens = [t for t in _LURE_TOKENS if t in label]
        if len(tokens) < 2:
            return []
        return [self.finding(
            id="URL_LURE_DOMAIN",
            severity=Severity.MEDIUM,
            title="Domain built from credential-lure keywords",
            description=(
                f"The registered domain '{reg}' is assembled from account/verification "
                f"lure words ({', '.join(tokens)}). Legitimate services rarely register "
                "such generic 'secure-account-verify' style domains."
            ),
            evidence={**base_ev, "host": host, "registered_domain": reg,
                      "lure_tokens": tokens},
            confidence=0.5,
            recommendation="Treat generic account-verification domains as untrusted.",
            tags=["url", "lure", "credential-capture"],
            i18n_key="url.lure_domain",
            i18n_params={"reg": reg, "tokens": ", ".join(tokens)},
        )]

    # ------------------------------------------------------------------ #
    # Safe redirect resolution (opt-in, HEAD-only, no body/JS)
    # ------------------------------------------------------------------ #
    def _resolve_redirects(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        """Walk the redirect chain with HEAD-only requests, validating EVERY hop.

        Egress stays off unless both toggles are set. Even then we do NOT let ``requests``
        follow redirects transparently (that would trust the attacker's ``Location`` header):
        we walk the chain ourselves and, before dialing each hop, (1) require the host to be
        on ``host_allowlist`` when one is configured, and (2) reject any host that resolves to
        a private / loopback / link-local / reserved address. That closes the SSRF hole where
        an allowlisted shortener 30x-redirects into an internal service or the cloud metadata
        endpoint (169.254.169.254). HEAD means no body or JavaScript is ever fetched.
        (Residual: a DNS-rebind between our check and the dial is not fully closed; we resolve
        and validate immediately before each request to keep that window minimal.)
        """
        ucfg = config.url
        if not (ucfg.allow_network and ucfg.resolve_redirects):
            return []  # egress not authorised: emit nothing network-related

        try:
            import requests  # guarded: 'requests' is in the installed set, but stay safe
        except ImportError:
            return [self.finding(
                id="URL_REDIRECT_SKIPPED",
                severity=Severity.INFO,
                title="Redirect resolution skipped (requests unavailable)",
                description="Network resolution was enabled but 'requests' is not installed.",
                evidence={"enable": "pip install requests"},
                confidence=1.0,
                tags=["url", "degraded"],
                i18n_key="url.redirect_skipped",
            )]

        allowlist = {h.lower() for h in ucfg.host_allowlist}
        out: list[Finding] = []
        for url in self._dedupe(artifact.urls):
            host0 = (url.host or "").lower()
            if (url.scheme or "").lower() not in ("http", "https") or not host0:
                continue

            current = url.href
            final_host = host0
            blocked: Optional[tuple[str, str]] = None
            excessive = False
            fanged = defang(url.href)

            for hop in range(ucfg.max_redirects + 1):
                parts = urlsplit(current)
                host = (parts.hostname or "").lower()
                if (parts.scheme or "").lower() not in ("http", "https") or not host:
                    break
                if allowlist and host not in allowlist:
                    blocked = ("host", host)
                    break
                if self._host_is_internal(host):
                    blocked = ("internal", host)
                    break
                try:
                    resp = requests.head(current, allow_redirects=False, timeout=ucfg.request_timeout)
                except Exception as exc:  # noqa: BLE001 — network is best-effort
                    out.append(self.finding(
                        id="URL_REDIRECT_ERROR", severity=Severity.INFO,
                        title="Redirect resolution failed",
                        description=f"HEAD request for the link failed: {type(exc).__name__}.",
                        evidence={"href": fanged, "error": type(exc).__name__},
                        confidence=1.0, tags=["url", "redirect", "network-error"],
                        i18n_key="url.redirect_error",
                        i18n_params={"error": type(exc).__name__},
                    ))
                    blocked = ("error", host)
                    break
                final_host = host
                location = resp.headers.get("Location")
                if getattr(resp, "is_redirect", False) and location:
                    current = urljoin(current, location)
                    if hop == ucfg.max_redirects:
                        excessive = True
                    continue
                break

            if blocked and blocked[0] == "internal":
                out.append(self.finding(
                    id="URL_REDIRECT_BLOCKED_INTERNAL", severity=Severity.HIGH,
                    title="Redirect targets an internal address — blocked",
                    description=(
                        f"A hop in this link's redirect chain pointed at '{blocked[1]}', which "
                        "resolves to a private/internal address. Scop3 refused to dial it. A "
                        "link that redirects inward is a hallmark of an SSRF lure."
                    ),
                    evidence={"href": fanged, "blocked_host": blocked[1]},
                    confidence=0.8,
                    recommendation="Do not resolve this link outside a locked-down sandbox.",
                    tags=["url", "redirect", "ssrf", "blocked"],
                    i18n_key="url.redirect_blocked_internal",
                    i18n_params={"blocked_host": blocked[1]},
                ))
            elif blocked and blocked[0] == "host":
                out.append(self.finding(
                    id="URL_REDIRECT_BLOCKED_HOST", severity=Severity.MEDIUM,
                    title="Redirect left the allowlist — stopped",
                    description=(
                        f"The redirect chain tried to reach '{blocked[1]}', which is not on the "
                        "configured host_allowlist, so resolution stopped there."
                    ),
                    evidence={"href": fanged, "blocked_host": blocked[1]},
                    confidence=0.5, tags=["url", "redirect", "allowlist"],
                    i18n_key="url.redirect_blocked_host",
                    i18n_params={"blocked_host": blocked[1]},
                ))

            if excessive:
                out.append(self.finding(
                    id="URL_REDIRECT_EXCESSIVE", severity=Severity.MEDIUM,
                    title="Excessive redirect chain",
                    description=(f"The link kept redirecting past the cap of {ucfg.max_redirects} hops."),
                    evidence={"href": fanged, "max_redirects": ucfg.max_redirects},
                    confidence=0.6, tags=["url", "redirect"],
                    i18n_key="url.redirect_excessive",
                    i18n_params={"max_redirects": ucfg.max_redirects},
                ))

            if final_host and final_host != host0 and not blocked:
                out.append(self.finding(
                    id="URL_REDIRECT_LANDING", severity=Severity.MEDIUM,
                    title="Link redirects to a different host",
                    description=(
                        f"The link resolved (via HEAD, no page rendered) from '{host0}' to a "
                        f"different landing host '{final_host}'."
                    ),
                    evidence={"href": fanged, "landing_host": final_host,
                              "landing_domain": registered_domain(final_host)},
                    confidence=0.7,
                    recommendation="Score the landing host, not the wrapper.",
                    tags=["url", "redirect", "landing"],
                    i18n_key="url.redirect_landing",
                    i18n_params={"host0": host0, "final_host": final_host},
                ))
        return out

    @staticmethod
    def _host_is_internal(host: str) -> bool:
        """True if ``host`` is, or resolves to, a private/loopback/link-local/reserved IP.

        Unresolvable hosts return True (treated as unsafe) so redirect resolution never
        dials a name it could not vet. This is the per-hop SSRF guard.
        """
        bare = host.strip("[]")
        if is_ip(bare):
            return is_private_ip(bare)
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:  # noqa: BLE001 — unresolvable -> unsafe
            return True
        return any(is_private_ip(info[4][0]) for info in infos)

    # ------------------------------------------------------------------ #
    # Small parsing helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _reg_is_brand_owned(reg: Optional[str], brands: list[str]) -> bool:
        """True if the registered domain's own label is a known brand (i.e. brand-owned).

        ``office365.com`` and ``amazon.com`` are brand-owned, so brand tokens nested under
        them (``outlook.office365.com``, ``aws.amazon.com``) are legitimate, not spoofs.
        """
        if not reg:
            return False
        return reg.split(".")[0].lower() in brands

    @staticmethod
    def _brand_from_skeleton(reg_skel: str, brands: list[str]) -> Optional[str]:
        """Return a brand whose SKELETON equals the skeleton's domain label."""
        label = reg_skel.split(".")[0]
        for brand in brands:
            if label == ascii_skeleton(brand):
                return brand
        return None

    @staticmethod
    def _host_from_text(text: str) -> Optional[str]:
        """Extract a host from display text that is itself a URL or a bare host."""
        text = text.strip()
        if "://" in text:
            host = urlsplit(text).hostname
            return host.lower() if host else None
        # Bare "www.paypal.com/verify" or "paypal.com" style text.
        m = re.match(r"(?i)^(?:www\.)?([a-z0-9.\-]+\.[a-z]{2,})", text)
        if m and "." in m.group(1):
            return m.group(1).lower().rstrip(".")
        return None

    @staticmethod
    def _authority(href: str) -> Optional[str]:
        m = re.match(r"(?i)^[a-z][a-z0-9+.\-]*://([^/\\?#]+)", href.strip())
        return m.group(1) if m else None

    @classmethod
    def _port(cls, href: str) -> Optional[int]:
        authority = cls._authority(href)
        if not authority:
            return None
        hostport = authority.rsplit("@", 1)[-1]
        # Ignore IPv6 bracket form for port sniffing simplicity; grab trailing :NNNN.
        m = re.search(r":(\d{1,5})$", hostport)
        return int(m.group(1)) if m else None
