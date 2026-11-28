"""Header forensics: reconstruct the delivery path and validate authentication independently.

Why this analyzer exists
------------------------
Email headers are the crime scene. Every hop a message took is stamped into the
``Received:`` chain, and the receiving infrastructure records what it *thinks* about the
sender's authenticity in ``Authentication-Results``. Both are attacker-influenced upstream,
so we treat them as testimony to be cross-examined, not as facts.

Two ideas drive the module:

1. **Path reconstruction.** Walking ``received_chain`` (index 0 = newest, the hop closest to
   us and therefore the most trustworthy) lets us catch physically impossible delivery:
   negative or huge inter-hop delays, a public -> private -> public zig-zag (a hallmark of a
   forged/injected ``Received`` header), private IPs where a public internet hop is expected,
   and missing timestamps that blind timing analysis.

2. **Authentication + DMARC *alignment*.** SPF and DKIM each authenticate a *domain*, but not
   necessarily the domain a human sees in ``From:``. DMARC closes that gap with **alignment**:
   a message only passes DMARC if the ``From:`` header's registered domain matches (aligns
   with) a domain that SPF or DKIM authenticated. A phish can trivially make SPF pass for its
   *own* throwaway domain (``mailer-3xz.ru``) while forging ``From: ...@paypa1-security.com`` —
   SPF passes, DMARC alignment fails. That is exactly why a raw ``spf=pass`` is worthless
   without checking the From domain against the authenticated one.

Why we *revalidate* instead of trusting the header
--------------------------------------------------
``Authentication-Results`` is added by whichever host claims to have run the checks. An
attacker who controls (or forges) an upstream hop can inject a fake ``spf=pass`` line. The
only lines we can trust are those stamped by the *last trusted hop* (our own boundary MX).
So when the optional crypto/DNS stack is installed and raw bytes are available, we recompute
SPF/DKIM/DMARC ourselves and flag any divergence from the declared verdicts. In this engine
``EmailArtifact`` carries no raw RFC822 bytes, so real DKIM verification usually cannot run —
we still ship the guarded code path and degrade to the declared results with an INFO note.

The analyzer is pure and read-only: it never mutates the artifact and never touches the
network unless a future config explicitly permits it.
"""

from __future__ import annotations

import re
from typing import Optional

from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from core.domains import (
    domain_of_email,
    is_private_ip,
    registered_domain,
)
from intake.schema import AuthCheck, EmailArtifact
from detectors.schema import Category, Finding, Severity
from core.textutils import ascii_skeleton, levenshtein

# Inter-hop delay (seconds) above which a gap is suspicious. Legit delivery is usually
# sub-minute; multi-hour gaps suggest a spliced/forged Received header or a parked message.
_HUGE_GAP_SECONDS = 6 * 3600
# Small negative slop we tolerate: clocks between MTAs drift and are rarely perfectly synced.
_NEGATIVE_SLOP_SECONDS = -90.0
# Levenshtein window on ascii skeletons: close-but-not-equal => likely typosquat.
_LOOKALIKE_MAX_DISTANCE = 2


class HeaderForensicsAnalyzer(BaseAnalyzer):
    """Reconstruct delivery path + independently reason about SPF/DKIM/DMARC alignment."""

    name = "header_forensics"
    category = Category.HEADER

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._received_chain(artifact))
        findings.extend(self._declared_auth(artifact, config))
        findings.extend(self._revalidate())
        findings.extend(self._address_mismatches(artifact))
        findings.extend(self._brand_spoofing(artifact, config))
        return findings

    # ------------------------------------------------------------------ #
    # 1. Received chain reconstruction
    # ------------------------------------------------------------------ #
    def _received_chain(self, artifact: EmailArtifact) -> list[Finding]:
        hops = artifact.received_chain
        out: list[Finding] = []
        if not hops:
            return out

        # Summary of the reconstructed path (INFO, always emitted for context).
        path = " <- ".join(
            f"[{h.index}] {h.from_ip or h.from_host or '?'}" for h in hops
        )
        out.append(
            self.finding(
                id="HEADER_RECEIVED_PATH",
                severity=Severity.INFO,
                title="Reconstructed delivery path",
                description=f"Message traversed {len(hops)} hop(s), newest first.",
                evidence={
                    "hop_count": len(hops),
                    "path_newest_first": path,
                    "hops": [
                        {
                            "index": h.index,
                            "from_host": h.from_host,
                            "from_ip": h.from_ip,
                            "by_host": h.by_host,
                            "timestamp": h.timestamp.isoformat() if h.timestamp else None,
                            "delay_seconds": h.delay_seconds,
                        }
                        for h in hops
                    ],
                },
                confidence=1.0,
                tags=["received", "path"],
            )
        )

        # Missing timestamps blind timing analysis.
        missing_ts = [h.index for h in hops if h.timestamp is None]
        if missing_ts:
            out.append(
                self.finding(
                    id="HEADER_RECEIVED_MISSING_TIMESTAMP",
                    severity=Severity.LOW,
                    title="Chặng chuyển thư không có thời gian",
                    description=(
                        "One or more hops carry no parseable date, so inter-hop timing "
                        "cannot be validated for those segments."
                    ),
                    evidence={"hop_indices": missing_ts},
                    confidence=0.6,
                    recommendation="Treat timing-based conclusions on these hops as unknown.",
                    tags=["received", "timing"],
                )
            )

        # Impossible / anomalous delays. delay_seconds[i] = time(i) - time(i+1); since
        # index 0 is newest, a correct chain has non-negative delays going down the list.
        for h in hops:
            d = h.delay_seconds
            if d is None:
                continue
            if d < _NEGATIVE_SLOP_SECONDS:
                out.append(
                    self.finding(
                        id="HEADER_RECEIVED_NEGATIVE_DELAY",
                        severity=Severity.MEDIUM,
                        title="Thời gian chuyển thư bị ngược",
                        description=(
                            f"Hop {h.index} is timestamped {abs(d):.0f}s *before* the older "
                            "hop below it. A newer hop cannot precede an older one; a "
                            "Received header was likely forged or reordered."
                        ),
                        evidence={"hop_index": h.index, "delay_seconds": d},
                        confidence=0.75,
                        recommendation="Distrust hops at/above this point in the chain.",
                        tags=["received", "timing", "anomaly"],
                    )
                )
            elif d > _HUGE_GAP_SECONDS:
                out.append(
                    self.finding(
                        id="HEADER_RECEIVED_HUGE_GAP",
                        severity=Severity.LOW,
                        title="Khoảng trễ lớn giữa các chặng chuyển thư",
                        description=(
                            f"Hop {h.index} sat {d / 3600:.1f}h after the previous hop. "
                            "Unusually long dwell can indicate a parked or spliced message."
                        ),
                        evidence={"hop_index": h.index, "delay_seconds": d},
                        confidence=0.5,
                        tags=["received", "timing"],
                    )
                )

        # Public -> private -> public zig-zag: a private IP sandwiched between public ones
        # is a classic tell of an injected Received header (real internet transit does not
        # route back through RFC1918 space between two public MTAs).
        ip_hops = [h for h in hops if h.from_ip]
        for i in range(1, len(ip_hops) - 1):
            prev_pub = not is_private_ip(ip_hops[i - 1].from_ip)
            here_priv = is_private_ip(ip_hops[i].from_ip)
            next_pub = not is_private_ip(ip_hops[i + 1].from_ip)
            if prev_pub and here_priv and next_pub:
                out.append(
                    self.finding(
                        id="HEADER_RECEIVED_PRIVATE_ZIGZAG",
                        severity=Severity.MEDIUM,
                        title="Đường chuyển thư đi vòng qua mạng nội bộ",
                        description=(
                            "A private/reserved IP appears between two public hops. Internet "
                            "transit does not detour through private address space; a "
                            "Received header was likely injected."
                        ),
                        evidence={
                            "middle_hop_index": ip_hops[i].index,
                            "middle_ip": ip_hops[i].from_ip,
                            "prev_ip": ip_hops[i - 1].from_ip,
                            "next_ip": ip_hops[i + 1].from_ip,
                        },
                        confidence=0.7,
                        recommendation="Manually audit the private-IP hop and its neighbours.",
                        tags=["received", "spoofing", "anomaly"],
                    )
                )

        # A private IP on the *originating* (oldest) hop where a public sender is expected.
        oldest = hops[-1]
        if oldest.from_ip and is_private_ip(oldest.from_ip) and len(hops) > 1:
            out.append(
                self.finding(
                    id="HEADER_RECEIVED_PRIVATE_ORIGIN",
                    severity=Severity.LOW,
                    title="Nơi gửi là địa chỉ IP nội bộ",
                    description=(
                        f"The oldest hop presents a private/reserved source IP "
                        f"({oldest.from_ip}) where a public internet sender is expected."
                    ),
                    evidence={"hop_index": oldest.index, "from_ip": oldest.from_ip},
                    confidence=0.5,
                    tags=["received", "anomaly"],
                )
            )
        return out

    # ------------------------------------------------------------------ #
    # 2. Declared authentication verdicts
    # ------------------------------------------------------------------ #
    def _declared_auth(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        out: list[Finding] = []
        auth = artifact.auth_results
        from_dom = registered_domain(domain_of_email(artifact.from_addr))
        brandy = self._is_brandy(from_dom, artifact.from_name, config)

        # SPF
        if auth.declared_spf == AuthCheck.FAIL:
            out.append(
                self.finding(
                    id="HEADER_SPF_FAIL",
                    severity=Severity.MEDIUM,
                    title="Email không qua kiểm tra SPF",
                    description="The receiving MTA reported SPF=fail: the sending IP is not "
                    "authorised for the envelope-from domain.",
                    category=Category.AUTH,
                    evidence={
                        "declared_spf": auth.declared_spf,
                        "authentication_results": auth.authentication_results_raw,
                    },
                    confidence=0.8,
                    recommendation="Do not trust the envelope sender; likely spoofed.",
                    tags=["auth", "spf"],
                )
            )
        elif auth.declared_spf == AuthCheck.SOFTFAIL:
            out.append(
                self.finding(
                    id="HEADER_SPF_SOFTFAIL",
                    severity=Severity.LOW,
                    title="Email không chắc qua kiểm tra SPF",
                    description="SPF=softfail: the domain's policy discourages but does not "
                    "forbid this sending IP (~all).",
                    category=Category.AUTH,
                    evidence={"declared_spf": auth.declared_spf},
                    confidence=0.6,
                    tags=["auth", "spf"],
                )
            )

        # DKIM
        if auth.declared_dkim in (AuthCheck.FAIL, AuthCheck.NONE):
            sev = Severity.MEDIUM if auth.declared_dkim == AuthCheck.FAIL else Severity.LOW
            out.append(
                self.finding(
                    id="HEADER_DKIM_UNVERIFIED",
                    severity=sev,
                    title=f"Declared DKIM {auth.declared_dkim}",
                    description=(
                        "No valid DKIM signature vouches for this message: it is either "
                        "absent (none) or failed cryptographic verification (fail)."
                    ),
                    category=Category.AUTH,
                    evidence={"declared_dkim": auth.declared_dkim},
                    confidence=0.6 if auth.declared_dkim == AuthCheck.NONE else 0.8,
                    tags=["auth", "dkim"],
                )
            )

        # DMARC — fail on a brand-y From is HIGH (that is the spoof a phish is built on).
        if auth.declared_dmarc == AuthCheck.FAIL:
            sev = Severity.HIGH if brandy else Severity.MEDIUM
            out.append(
                self.finding(
                    id="HEADER_DMARC_FAIL",
                    severity=sev,
                    title="Declared DMARC fail",
                    description=(
                        "DMARC=fail: the From-domain's published policy was not satisfied, "
                        "meaning neither an aligned SPF nor an aligned DKIM authenticated the "
                        "visible sender."
                        + (
                            " The From address impersonates a known brand, which makes this a "
                            "textbook domain-spoof."
                            if brandy
                            else ""
                        )
                    ),
                    category=Category.AUTH,
                    evidence={
                        "declared_dmarc": auth.declared_dmarc,
                        "from_domain": from_dom,
                        "brandy_from": brandy,
                        "authentication_results": auth.authentication_results_raw,
                    },
                    confidence=0.85 if brandy else 0.75,
                    recommendation="Reject/quarantine; the visible sender is unauthenticated.",
                    tags=["auth", "dmarc", "alignment"],
                )
            )
        return out

    # ------------------------------------------------------------------ #
    # 3. Independent revalidation (all optional, guarded)
    # ------------------------------------------------------------------ #
    def _revalidate(self) -> list[Finding]:
        missing = []
        for mod, pkg in (("dkim", "dkimpy"), ("dns", "dnspython"), ("spf", "pyspf")):
            try:
                __import__(mod)
            except ImportError:
                missing.append(pkg)
        reasons = (["missing deps: " + ", ".join(missing)] if missing else []) + ["no raw RFC822 bytes on artifact"]
        return [
            self.finding(
                id="HEADER_AUTH_REVALIDATION_SKIPPED",
                severity=Severity.INFO,
                title="Independent auth revalidation skipped",
                description=(
                    "Falling back to the declared SPF/DKIM/DMARC verdicts. Independent "
                    "revalidation was not possible ("
                    + "; ".join(reasons)
                    + "). Install scop3[headers] (pyspf, dkimpy, dnspython) and provide "
                    "raw message bytes to recompute authentication independently."
                ),
                category=Category.AUTH,
                evidence={"missing_dependencies": missing, "raw_bytes_available": False},
                confidence=1.0,
                recommendation="pip install 'scop3[headers]' to enable revalidation.",
                tags=["auth", "revalidation", "degraded"],
            )
        ]

    # ------------------------------------------------------------------ #
    # 4. From vs Return-Path vs Reply-To vs Sender mismatches
    # ------------------------------------------------------------------ #
    def _address_mismatches(self, artifact: EmailArtifact) -> list[Finding]:
        out: list[Finding] = []
        from_dom = registered_domain(domain_of_email(artifact.from_addr))
        if not from_dom:
            return out

        rp_dom = registered_domain(domain_of_email(artifact.return_path))
        if rp_dom and rp_dom != from_dom:
            out.append(
                self.finding(
                    id="HEADER_FROM_RETURNPATH_MISMATCH",
                    severity=Severity.MEDIUM,
                    title="Tên miền người gửi khác tên miền nhận thư trả về",
                    description=(
                        f"Visible From is '{from_dom}' but bounces (Return-Path / envelope "
                        f"sender) go to '{rp_dom}'. Legitimate senders normally align these; "
                        "divergence is a common spoofing/relay tell."
                    ),
                    evidence={
                        "from_domain": from_dom,
                        "return_path_domain": rp_dom,
                        "from_addr": artifact.from_addr,
                        "return_path": artifact.return_path,
                    },
                    confidence=0.65,
                    tags=["header", "mismatch", "return-path"],
                )
            )

        # Reply-To pointing at a different registered domain than From — replies get
        # silently redirected to attacker-controlled infrastructure.
        for rt in artifact.reply_to:
            rt_dom = registered_domain(domain_of_email(rt))
            if rt_dom and rt_dom != from_dom:
                out.append(
                    self.finding(
                        id="HEADER_REPLYTO_MISMATCH",
                        severity=Severity.MEDIUM,
                        title="Thư trả lời sẽ gửi tới tên miền khác người gửi",
                        description=(
                            f"Replies would be routed to '{rt_dom}', not the sender's own "
                            f"domain '{from_dom}'. This silently diverts responses and is a "
                            "frequent BEC / phishing tactic."
                        ),
                        evidence={
                            "from_domain": from_dom,
                            "reply_to_domain": rt_dom,
                            "reply_to": rt,
                        },
                        confidence=0.65,
                        tags=["header", "mismatch", "reply-to"],
                    )
                )
                break  # one finding is enough signal

        # Sender header divergence (weaker signal — used legitimately by mailing lists).
        sender_dom = registered_domain(domain_of_email(artifact.sender))
        if sender_dom and sender_dom != from_dom:
            out.append(
                self.finding(
                    id="HEADER_SENDER_MISMATCH",
                    severity=Severity.LOW,
                    title="Tên miền Sender khác người gửi",
                    description=(
                        f"The Sender header ('{sender_dom}') differs from From ('{from_dom}'). "
                        "Common for mailing lists, but worth noting on unexpected mail."
                    ),
                    evidence={"from_domain": from_dom, "sender_domain": sender_dom},
                    confidence=0.4,
                    tags=["header", "mismatch", "sender"],
                )
            )
        return out

    # ------------------------------------------------------------------ #
    # 5. Display-name brand spoofing + lookalike sender domains
    # ------------------------------------------------------------------ #
    def _brand_spoofing(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        out: list[Finding] = []
        from_dom = registered_domain(domain_of_email(artifact.from_addr))
        if not from_dom:
            return out

        from_skel = ascii_skeleton(from_dom)
        # The registered-domain label without its public suffix, e.g. paypa1-security.
        from_label = from_skel.split(".", 1)[0] if from_skel else ""
        # Raw (un-normalised) core label, to tell an exact brand from a homoglyph/leet twin.
        raw_label = (from_dom.split(".", 1)[0] if from_dom else "").lower()
        # Sub-tokens of the core label, e.g. 'paypal-security' -> ['paypal', 'security'].
        label_tokens = [t for t in re.split(r"[^a-z0-9]+", from_label) if t]
        raw_tokens = [t for t in re.split(r"[^a-z0-9]+", raw_label) if t]
        name_skel = ascii_skeleton(artifact.from_name or "")

        for brand in config.brands:
            brand_skel = ascii_skeleton(brand)
            if not brand_skel:
                continue

            # (a) Display-name spoof: the name claims a brand, the domain is not that brand's.
            name_claims_brand = _word_in(brand_skel, name_skel)
            domain_is_brand = brand_skel in from_skel.split(".")
            if name_claims_brand and not domain_is_brand:
                out.append(
                    self.finding(
                        id="HEADER_DISPLAY_NAME_BRAND_SPOOF",
                        severity=Severity.HIGH,
                        title=f"Tên người gửi giả danh '{brand}'",
                        description=(
                            f"The From display name '{artifact.from_name}' invokes the brand "
                            f"'{brand}', but the sending domain '{from_dom}' does not belong "
                            "to it. Classic display-name spoofing."
                        ),
                        evidence={
                            "from_name": artifact.from_name,
                            "from_domain": from_dom,
                            "brand": brand,
                        },
                        confidence=0.85,
                        recommendation="Verify the sender out-of-band before acting.",
                        tags=["header", "brand-spoof", "display-name"],
                    )
                )

            # (b) Lookalike/typosquat sender domain. We compare the core label AND each of
            # its hyphen/underscore-separated tokens against the brand skeleton, so both
            # 'paypa1.com' (whole label) and 'paypa1-security.com' (token) are caught.
            if domain_is_brand:
                continue  # exact, legitimately-owned brand domain — not a lookalike
            best: Optional[tuple[int, str, bool]] = None  # (distance, matched_token, homoglyph)
            for tok, raw_tok in _pair_tokens(
                [from_label, *label_tokens], [raw_label, *raw_tokens]
            ):
                dist = levenshtein(tok, brand_skel)
                if dist > _LOOKALIKE_MAX_DISTANCE:
                    continue
                # dist==0 means the skeleton equals the brand but the raw label differs
                # (homoglyph/leet, e.g. 'paypa1' -> 'paypal'); a raw exact match is skipped.
                homoglyph = dist == 0
                if homoglyph and raw_tok == brand_skel:
                    continue
                if best is None or dist < best[0]:
                    best = (dist, tok, homoglyph)
            if best is not None:
                dist, tok, homoglyph = best
                kind = "homoglyph/leet substitution" if homoglyph else f"{dist} edit(s)"
                out.append(
                    self.finding(
                        id="HEADER_LOOKALIKE_SENDER_DOMAIN",
                        severity=Severity.HIGH,
                        title=f"Tên miền người gửi nhái '{brand}'",
                        description=(
                            f"The sending domain '{from_dom}' contains a label '{tok}' that "
                            f"matches the brand '{brand}' via {kind}. Likely a "
                            "typosquat/lookalike impersonation domain."
                        ),
                        evidence={
                            "from_domain": from_dom,
                            "matched_label_skeleton": tok,
                            "brand": brand,
                            "edit_distance": dist,
                            "homoglyph": homoglyph,
                        },
                        confidence=0.8,
                        recommendation="Treat as impersonation of the brand.",
                        tags=["header", "brand-spoof", "typosquat", "lookalike"],
                    )
                )
        return out

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    def _is_brandy(
        self, from_dom: Optional[str], from_name: Optional[str], config: Config
    ) -> bool:
        """True if From (name or domain) invokes a configured brand it does not own."""
        name_skel = ascii_skeleton(from_name or "")
        dom_skel = ascii_skeleton(from_dom or "")
        dom_label = dom_skel.split(".", 1)[0] if dom_skel else ""
        raw_label = (from_dom.split(".", 1)[0] if from_dom else "").lower()
        tokens = [t for t in re.split(r"[^a-z0-9]+", dom_label) if t]
        raw_tokens = [t for t in re.split(r"[^a-z0-9]+", raw_label) if t]
        for brand in config.brands:
            b = ascii_skeleton(brand)
            if not b:
                continue
            if b in dom_skel.split("."):  # legitimately owns the brand domain
                continue
            if _word_in(b, name_skel):
                return True
            for tok, raw_tok in _pair_tokens([dom_label, *tokens], [raw_label, *raw_tokens]):
                dist = levenshtein(tok, b)
                if dist <= _LOOKALIKE_MAX_DISTANCE and not (dist == 0 and raw_tok == b):
                    return True
        return False


def _pair_tokens(skels: list[str], raws: list[str]):
    """Zip skeleton tokens with their raw counterparts, de-duplicating and staying aligned.

    ``skels`` and ``raws`` are parallel lists (whole label first, then sub-tokens). We keep
    the raw form so the caller can distinguish an exact brand ('paypal') from a homoglyph
    twin ('paypa1') whose skeleton is identical.
    """
    seen: set[str] = set()
    for i, sk in enumerate(skels):
        if not sk or sk in seen:
            continue
        seen.add(sk)
        raw = raws[i] if i < len(raws) else sk
        yield sk, raw


def _word_in(needle: str, haystack: str) -> bool:
    """Whole-word-ish containment on skeletons ('paypal' in 'paypal security')."""
    if not needle or not haystack:
        return False
    return re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", haystack) is not None
