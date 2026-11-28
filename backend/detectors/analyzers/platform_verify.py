"""Platform / brand impersonation verification against a curated official-domain dataset.

Phishing lives in the gap between what a link *claims to be* and where it *actually goes*.
This analyzer closes that gap for the brands victims are told to trust. It ships a small,
auditable dataset of every brand's legitimate registrable domains (``data/official_domains.yaml``)
and, for each URL (and optionally the sender domain), asks two questions:

- **Impersonation** — does the host *evoke* a tracked brand (the brand token appears in the
  host/subdomain labels, or the host's ASCII skeleton is within a couple of edits of the brand
  or one of its official domain labels) while its registrable domain is **not** one the brand
  actually owns? ``paypal.com.secure-verify-desk.com`` screams "PayPal" but the eTLD+1 the
  browser trusts is ``secure-verify-desk.com``. That is impersonation (ATT&CK T1656).

- **Typosquat** — is the registrable domain a near-miss of a *real* official domain, produced by
  a deletion / insertion / transposition / substitution / homoglyph-leet swap / TLD swap? We
  generate those permutations in pure Python (dnstwist-style, no dependency) and match against
  them, so ``paypa1.com`` / ``paypall.com`` / ``paypal.co`` are caught even when no brand token
  is literally present.

**Why an allowlist of official domains beats a blocklist of bad ones.** A blocklist only knows
the malicious domains someone already reported — it is always chasing the last campaign, and a
fresh ``paypal-secure-2026.com`` registered this morning sails straight through. An allowlist
inverts the burden of proof: we enumerate the *finite, slow-changing* set of domains a brand
legitimately owns, and treat everything that impersonates the brand yet falls outside that set
as hostile. New attacker domains are caught on day zero because they were never on the list of
things the brand owns. The trade-off — maintaining the dataset — is exactly the trade-off we
want: small, curatable, and auditable by a human.

Read-only and offline by default. The optional live registration check (DNS/RDAP to see which
generated permutations actually exist) is gated behind ``config.platform_verify.enable_live_check``
and its dependencies are guarded; the base install stays fully offline. A ``BRAND_VERIFIED_OFFICIAL``
finding is purely informational and never lowers risk — structure still rules.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional

import re

import yaml

from detectors.analyzers.base import BaseAnalyzer
from core.config import ROOT, Config
from core.domains import (
    FREEMAIL,
    _MULTI_SUFFIXES,
    domain_of_email,
    email_domains,
    is_ip,
    is_private_ip,
    registered_domain,
    subdomain_labels,
)
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact
from core.textutils import ascii_skeleton, defang, levenshtein

# Homoglyph / leet swaps used in typosquat generation (both directions).
_HOMOGLYPHS = {
    "o": ["0"], "0": ["o"],
    "l": ["1", "i"], "1": ["l", "i"], "i": ["1", "l"],
    "e": ["3"], "3": ["e"],
    "a": ["4", "@"], "4": ["a"],
    "s": ["5", "$"], "5": ["s"],
    "b": ["8"], "8": ["b"],
}
_KEYBOARD = "abcdefghijklmnopqrstuvwxyz0123456789-"
_COMMON_TLDS = ["com", "net", "co", "vn", "com.vn", "org", "info", "app"]


# --------------------------------------------------------------------------- #
# Typosquat permutation generator (pure python, dnstwist-style)
# --------------------------------------------------------------------------- #
def _split_domain(domain: str) -> tuple[str, str]:
    """Split a registrable domain into (name-label, tld). ``paypal.com`` -> ('paypal', 'com'),
    ``vietcombank.com.vn`` -> ('vietcombank', 'com.vn')."""
    domain = (domain or "").strip().lower().strip(".")
    if "." not in domain:
        return domain, ""
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[:-2]), ".".join(labels[-2:])
    name, _, tld = domain.rpartition(".")
    return name, tld


def generate_permutations(domain: str, limit: int) -> set[str]:
    """Generate typosquat permutations of a registrable ``domain`` (dnstwist-style, offline).

    Covers character deletion, insertion, adjacent transposition, substitution,
    homoglyph/leet swaps (o<->0, l<->1, i<->1, ...) and common-TLD swaps (.com/.net/.co/.vn/.com.vn).
    The original domain is never included. Deterministic and capped at ``limit`` results so a
    long name can't explode the search. Operates on the *name label* only; the TLD is varied
    separately via the TLD-swap set.
    """
    if limit <= 0:
        return set()
    name, tld = _split_domain(domain)
    if not name:
        return set()

    # Emit in *priority* order: the highest-signal look-alikes (homoglyph/leet, transposition,
    # deletion, TLD swap) first, then the bulkier substitution/insertion sweeps. When the cap
    # bites, it drops the low-signal tail — not the paypa1.com-style homoglyph we most care about.
    ordered: list[str] = []
    seen: set[str] = set()

    def _emit(new_name: str, tld_override: Optional[str] = None) -> None:
        use_tld = tld if tld_override is None else tld_override
        cand = f"{new_name}.{use_tld}" if use_tld else new_name
        if new_name and cand != domain and cand not in seen:
            seen.add(cand)
            ordered.append(cand)

    # 1. Homoglyph / leet swaps (o<->0, l<->1, i<->1, ...), one occurrence at a time.
    for i, ch in enumerate(name):
        for repl in _HOMOGLYPHS.get(ch, ()):
            _emit(name[:i] + repl + name[i + 1 :])

    # 2. Common-TLD swaps: same name under a different popular TLD.
    if tld:
        for alt in _COMMON_TLDS:
            if alt != tld:
                _emit(name, alt)

    # 3. Adjacent transposition: swap neighbouring characters.
    for i in range(len(name) - 1):
        _emit(name[:i] + name[i + 1] + name[i] + name[i + 2 :])

    # 4. Deletion: drop one character.
    for i in range(len(name)):
        _emit(name[:i] + name[i + 1 :])

    # 5. Substitution: replace each character with every other keyboard character.
    for i, ch in enumerate(name):
        for repl in _KEYBOARD:
            if repl != ch:
                _emit(name[:i] + repl + name[i + 1 :])

    # 6. Insertion: insert every keyboard character at every position.
    for i in range(len(name) + 1):
        for ins in _KEYBOARD:
            _emit(name[:i] + ins + name[i:])

    return set(ordered[:limit])


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #
class PlatformVerifyAnalyzer(BaseAnalyzer):
    """Verify hosts against a curated dataset of brands' official registrable domains."""

    name = "platform_verify"
    category = Category.BRAND

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        dataset = self._load_dataset(config)
        if dataset is None:
            return [self.finding(
                id="BRAND_DATASET_MISSING", severity=Severity.INFO,
                title="Official-domains dataset unavailable",
                description="Could not load the official-domains dataset, so brand-impersonation and "
                            "typosquat checks were skipped.",
                evidence={"expected_path": str(self._resolve_path(config))},
                confidence=1.0, tags=["brand", "degraded"], defense_ref="D3-HD",
            )]
        brand_domains, official_set = dataset

        out: list[Finding] = []
        seen_hosts: set[str] = set()

        for host in self._candidate_hosts(artifact):
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            out.extend(self._check_host(host, brand_domains, official_set, config))
        out.extend(self._freemail_brand(artifact, brand_domains))

        # Never raise, never go silent: say we ran and found nothing brand-related.
        if not out:
            out.append(self.finding(
                id="BRAND_NO_MATCH", severity=Severity.INFO,
                title="No tracked-brand impersonation detected",
                description="No URL or sender domain evoked a tracked brand or matched a typosquat "
                            "permutation of an official domain.",
                evidence={"brands_tracked": len(brand_domains)},
                confidence=1.0, tags=["brand"], defense_ref="D3-HD",
            ))
        return out

    def _freemail_brand(self, artifact: EmailArtifact, brand_domains: dict[str, set[str]]) -> list[Finding]:
        out: list[Finding] = []
        for addr in dict.fromkeys([*artifact.emails, artifact.from_addr or ""]):
            dom = registered_domain(domain_of_email(addr))
            if dom not in FREEMAIL:
                continue
            raw = addr.rsplit("@", 1)[0].lower()
            local = ascii_skeleton(raw)
            tokens = {ascii_skeleton(t) for t in re.split(r"[._+\-]+", raw)} | set(re.split(r"[^a-z]+", raw))
            hit = next(((b, t) for b, ds in brand_domains.items() if dom not in ds
                        for t in {b} | {n for n in (_split_domain(d)[0] for d in ds) if len(n) >= 6}
                        if len(t) >= 4 and (t in tokens or (len(t) >= 6 and t in local))), None)
            if not hit:
                continue
            brand, token = hit
            out.append(self.finding(
                id="BRAND_FREEMAIL_IMPERSONATION", severity=Severity.HIGH,
                title=f"Email '{addr}' dùng tên '{brand}' trên hộp thư miễn phí {dom}",
                description=(
                    f"Phần tên '{addr.rsplit('@', 1)[0]}' chứa '{token}' nhưng hộp thư là {dom}, "
                    f"không phải tên miền chính thức của {brand} ({', '.join(sorted(brand_domains[brand]))})."
                ),
                evidence={"host": addr, "email": addr, "brand": brand,
                          "official_domains": sorted(brand_domains[brand])},
                confidence=0.8,
                recommendation=f"{brand} không liên hệ qua {dom}. Chỉ tin kênh trên trang chính thức.",
                tags=["brand", "impersonation", "freemail"], attack_technique="T1656", defense_ref="D3-HD",
            ))
        return out

    # ------------------------------------------------------------------ #
    # Dataset loading
    # ------------------------------------------------------------------ #
    def _resolve_path(self, config: Config) -> Path:
        raw = config.platform_verify.official_domains_path
        p = Path(raw)
        return p if p.is_absolute() else (ROOT / p)

    def _load_dataset(
        self, config: Config
    ) -> Optional[tuple[dict[str, set[str]], set[str]]]:
        """Return (brand -> official registrable domains, all official domains) or None."""
        path = self._resolve_path(config)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except Exception:  # noqa: BLE001 — missing/unreadable dataset degrades to INFO
            return None
        brands = (data or {}).get("brands") or {}
        if not isinstance(brands, dict):
            return None

        brand_domains: dict[str, set[str]] = {}
        official_set: set[str] = set()
        for brand, domains in brands.items():
            reg = {
                registered_domain(str(d).strip().lower())
                for d in (domains or [])
                if str(d).strip()
            }
            reg = {d for d in reg if d}
            if reg:
                brand_domains[str(brand).strip().lower()] = reg
                official_set |= reg
        if not brand_domains:
            return None
        return brand_domains, official_set

    # ------------------------------------------------------------------ #
    # Host extraction
    # ------------------------------------------------------------------ #
    def _candidate_hosts(self, artifact: EmailArtifact) -> Iterable[str]:
        for u in artifact.urls:
            host = (u.host or "").strip().lower().strip(".")
            if host and not is_ip(host):
                yield host
        from_dom = domain_of_email(artifact.from_addr)
        if from_dom and not is_ip(from_dom):
            yield from_dom
        yield from email_domains(artifact.emails)

    # ------------------------------------------------------------------ #
    # Per-host checks
    # ------------------------------------------------------------------ #
    def _check_host(
        self,
        host: str,
        brand_domains: dict[str, set[str]],
        official_set: set[str],
        config: Config,
    ) -> list[Finding]:
        reg = registered_domain(host)
        if not reg:
            return []

        # (a) The registrable domain is genuinely official -> informational only.
        if reg in official_set:
            owner = next((b for b, ds in brand_domains.items() if reg in ds), None)
            return [self.finding(
                id="BRAND_VERIFIED_OFFICIAL", severity=Severity.INFO,
                title=f"Official domain confirmed: {reg}",
                description=f"'{reg}' is a registrable domain officially owned by "
                            f"'{owner or 'a tracked brand'}'. Informational only; it never lowers risk.",
                evidence={"host": host, "registrable_domain": reg, "brand": owner,
                          "url": defang(host)},
                confidence=1.0, tags=["brand", "verified"], defense_ref="D3-HD",
            )]

        # (b) Which tracked brand, if any, does this host evoke?
        evoked = self._evoked_brand(host, reg, brand_domains)
        out: list[Finding] = []
        if evoked:
            brand, why = evoked
            out.append(self.finding(
                id="BRAND_IMPERSONATION", severity=Severity.HIGH,
                title=f"Giả danh '{brand}': link mang tên thương hiệu nhưng không phải tên miền chính thức",
                description=(
                    f"The host '{host}' evokes the brand '{brand}' ({why}), yet its registrable "
                    f"domain '{reg}' is not among {brand}'s official domains. The browser trusts "
                    f"'{reg}', not the brand — this is how look-alike links steal credentials."
                ),
                evidence={
                    "host": host,
                    "evoked_brand": brand,
                    "registrable_domain": reg,
                    "official_domains": sorted(brand_domains[brand]),
                    "why": why,
                    "url": defang(host),
                },
                confidence=0.9,
                recommendation="Do not enter credentials. Reach the brand via its known official "
                               "domain, typed by hand — never via this link.",
                tags=["brand", "impersonation", "lookalike"],
                attack_technique="T1656", defense_ref="D3-HD",
            ))

        # (c) Typosquat: does reg match a generated permutation of an official domain?
        typo = self._typosquat_of(reg, brand_domains, evoked, config)
        if typo:
            brand, target, live_note = typo
            # Don't double-fire noise: only add if it contributes the specific typo insight.
            if not (evoked and evoked[0] == brand and _split_domain(target)[0] in host.split(".")):
                out.append(self.finding(
                    id="BRAND_TYPOSQUAT", severity=Severity.HIGH,
                    title=f"Tên miền nhái tên miền chính thức '{target}'",
                    description=(
                        f"'{reg}' is a near-miss permutation of '{brand}'s official domain "
                        f"'{target}' (character edit / homoglyph / TLD swap). Registering a "
                        f"look-alike of a real domain is a classic credential-harvesting setup."
                        + (f" {live_note}" if live_note else "")
                    ),
                    evidence={
                        "registrable_domain": reg,
                        "brand": brand,
                        "official_domain": target,
                        "url": defang(host),
                        **({"live": live_note} if live_note else {}),
                    },
                    confidence=0.88,
                    recommendation="Treat as hostile. Verify by typing the brand's known domain "
                                   "by hand.",
                    tags=["brand", "typosquat", "lookalike"],
                    attack_technique="T1656", defense_ref="D3-HD",
                ))
        return out

    # ------------------------------------------------------------------ #
    def _evoked_brand(
        self, host: str, reg: str, brand_domains: dict[str, set[str]]
    ) -> Optional[tuple[str, str]]:
        """Return (brand, reason) if the host evokes a tracked brand, else None.

        Two evocation signals: (1) a brand token appears literally among the host / subdomain
        labels; (2) the host's registrable *name label*, after ASCII-skeleton normalisation,
        matches or is within levenshtein 1-2 of a brand name or one of its official domain labels.
        """
        labels = {lbl for lbl in host.split(".") if lbl}
        labels |= set(subdomain_labels(host))
        skel_labels = {ascii_skeleton(lbl) for lbl in labels}

        reg_name = _split_domain(reg)[0]
        reg_skel = ascii_skeleton(reg_name)

        for brand, domains in brand_domains.items():
            # (1) literal brand token in a label (only meaningful for names of real length).
            if len(brand) >= 4 and (brand in labels or brand in skel_labels):
                return brand, f"brand token '{brand}' appears in the host labels"
            # official-domain name labels for this brand, e.g. vietcombank, viettelpost, paypal.
            targets = {brand} | {_split_domain(d)[0] for d in domains}
            for t in targets:
                if len(t) < 4:
                    continue
                dist = levenshtein(reg_skel, ascii_skeleton(t))
                if 1 <= dist <= 2:
                    return brand, (
                        f"registrable label '{reg_name}' is within edit distance {dist} of "
                        f"'{t}' (skeleton match)"
                    )
        return None

    def _typosquat_of(
        self,
        reg: str,
        brand_domains: dict[str, set[str]],
        evoked: Optional[tuple[str, str]],
        config: Config,
    ) -> Optional[tuple[str, str, Optional[str]]]:
        """Return (brand, official_domain, live_note) if reg is a generated typosquat, else None."""
        limit = max(0, int(config.platform_verify.max_permutations))
        # If we already know the evoked brand, check its domains first (cheaper, higher signal).
        ordered = list(brand_domains.items())
        if evoked:
            ordered.sort(key=lambda kv: kv[0] != evoked[0])

        for brand, domains in ordered:
            for official in domains:
                if reg == official:
                    continue
                if reg in generate_permutations(official, limit):
                    live_note = self._live_check(reg, config)
                    return brand, official, live_note
        return None

    def _live_check(self, domain: str, config: Config) -> Optional[str]:
        """Optionally confirm a typosquat is actually registered (DNS/RDAP). Guarded + SSRF-safe."""
        if not config.platform_verify.enable_live_check:
            return None
        try:  # DNS resolution is an optional dependency in this environment.
            import dns.resolver  # type: ignore
        except Exception:  # noqa: BLE001 — base install stays offline
            return "live check skipped (dnspython not installed)"
        try:
            answers = dns.resolver.resolve(domain, "A", lifetime=config.web_live.request_timeout)
            ips = [r.to_text() for r in answers]
            # SSRF guard: never treat an internal/private resolution as a live external host.
            if any(is_private_ip(ip) for ip in ips):
                return "live check skipped (resolved to a private/internal address)"
            return "confirmed registered (has an A record)"
        except Exception:  # noqa: BLE001 — NXDOMAIN / timeout / any resolver error
            return "not currently resolvable (may be parked or unregistered)"
