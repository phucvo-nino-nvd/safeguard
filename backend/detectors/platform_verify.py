from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional

import re

import yaml

from detectors.base import BaseAnalyzer
from common.config import ROOT, Config
from common.domains import (
    FREEMAIL,
    _MULTI_SUFFIXES,
    domain_of_email,
    email_domains,
    is_ip,
    is_private_ip,
    registered_domain,
    subdomain_labels,
)
from common.schema import Category, Finding, Severity
from common.schema import EmailArtifact
from common.textutils import ascii_skeleton, defang, levenshtein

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


def _split_domain(domain: str) -> tuple[str, str]:
    domain = (domain or "").strip().lower().strip(".")
    if "." not in domain:
        return domain, ""
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[:-2]), ".".join(labels[-2:])
    name, _, tld = domain.rpartition(".")
    return name, tld


def generate_permutations(domain: str, limit: int) -> set[str]:
    if limit <= 0:
        return set()
    name, tld = _split_domain(domain)
    if not name:
        return set()

    ordered: list[str] = []
    seen: set[str] = set()

    def _emit(new_name: str, tld_override: Optional[str] = None) -> None:
        use_tld = tld if tld_override is None else tld_override
        cand = f"{new_name}.{use_tld}" if use_tld else new_name
        if new_name and cand != domain and cand not in seen:
            seen.add(cand)
            ordered.append(cand)

    for i, ch in enumerate(name):
        for repl in _HOMOGLYPHS.get(ch, ()):
            _emit(name[:i] + repl + name[i + 1 :])

    if tld:
        for alt in _COMMON_TLDS:
            if alt != tld:
                _emit(name, alt)

    for i in range(len(name) - 1):
        _emit(name[:i] + name[i + 1] + name[i] + name[i + 2 :])

    for i in range(len(name)):
        _emit(name[:i] + name[i + 1 :])

    for i, ch in enumerate(name):
        for repl in _KEYBOARD:
            if repl != ch:
                _emit(name[:i] + repl + name[i + 1 :])

    for i in range(len(name) + 1):
        for ins in _KEYBOARD:
            _emit(name[:i] + ins + name[i:])

    return set(ordered[:limit])


class PlatformVerifyAnalyzer(BaseAnalyzer):

    name = "platform_verify"
    category = Category.BRAND

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        dataset = self._load_dataset(config)
        if dataset is None:
            return [self.finding(
                id="BRAND_DATASET_MISSING", severity=Severity.INFO,
                title="Thiếu danh sách tên miền chính thức",
                description="Không tải được danh sách tên miền chính thức, nên bỏ qua bước kiểm tra mạo danh thương hiệu và tên miền nhái.",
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

        if not out:
            out.append(self.finding(
                id="BRAND_NO_MATCH", severity=Severity.INFO,
                title="Không thấy mạo danh thương hiệu nào",
                description="Không link hay tên miền người gửi nào gợi tới thương hiệu được theo dõi, cũng không giống tên miền chính thức nào.",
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

    def _resolve_path(self, config: Config) -> Path:
        raw = config.platform_verify.official_domains_path
        p = Path(raw)
        return p if p.is_absolute() else (ROOT / p)

    def _load_dataset(
        self, config: Config
    ) -> Optional[tuple[dict[str, set[str]], set[str]]]:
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

    def _candidate_hosts(self, artifact: EmailArtifact) -> Iterable[str]:
        for u in artifact.urls:
            host = (u.host or "").strip().lower().strip(".")
            if host and not is_ip(host):
                yield host
        from_dom = domain_of_email(artifact.from_addr)
        if from_dom and not is_ip(from_dom):
            yield from_dom
        yield from email_domains(artifact.emails)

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

        if reg in official_set:
            owner = next((b for b, ds in brand_domains.items() if reg in ds), None)
            return [self.finding(
                id="BRAND_VERIFIED_OFFICIAL", severity=Severity.INFO,
                title=f"Đúng tên miền chính thức: {reg}",
                description=f"'{reg}' là tên miền chính thức của '{owner or 'một thương hiệu được theo dõi'}'. Chỉ để tham khảo, không làm giảm mức rủi ro.",
                evidence={"host": host, "registrable_domain": reg, "brand": owner,
                          "url": defang(host)},
                confidence=1.0, tags=["brand", "verified"], defense_ref="D3-HD",
            )]

        evoked = self._evoked_brand(host, reg, brand_domains)
        out: list[Finding] = []
        if evoked:
            brand, why = evoked
            out.append(self.finding(
                id="BRAND_IMPERSONATION", severity=Severity.HIGH,
                title=f"Giả danh '{brand}': link mang tên thương hiệu nhưng không phải tên miền chính thức",
                description=(
                    f"Địa chỉ '{host}' gợi tới thương hiệu '{brand}' ({why}), nhưng tên miền thật '{reg}' không nằm trong danh sách tên miền chính thức của {brand}. Trình duyệt tin '{reg}', không phải thương hiệu; đây là cách link nhái lấy cắp tài khoản."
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
                recommendation="Đừng nhập thông tin đăng nhập. Tự gõ tên miền chính thức của thương hiệu, đừng đi qua link này.",
                tags=["brand", "impersonation", "lookalike"],
                attack_technique="T1656", defense_ref="D3-HD",
            ))

        typo = self._typosquat_of(reg, brand_domains, evoked, config)
        if typo:
            brand, target, live_note = typo
            if not (evoked and evoked[0] == brand and _split_domain(target)[0] in host.split(".")):
                out.append(self.finding(
                    id="BRAND_TYPOSQUAT", severity=Severity.HIGH,
                    title=f"Tên miền nhái tên miền chính thức '{target}'",
                    description=(
                        f"'{reg}' chỉ khác chút ít so với tên miền chính thức '{target}' của {brand} "
                        f"(sửa ký tự, dùng ký tự giống mắt hoặc đổi đuôi tên miền). Đăng ký "
                        f"tên miền nhái tên miền thật là cách lừa lấy tài khoản kinh điển."
                        + (f" Kiểm tra trực tuyến: {live_note}." if live_note else "")
                    ),
                    evidence={
                        "registrable_domain": reg,
                        "brand": brand,
                        "official_domain": target,
                        "url": defang(host),
                        **({"live": live_note} if live_note else {}),
                    },
                    confidence=0.88,
                    recommendation="Coi là nguy hiểm. Tự gõ tên miền chính thức của thương hiệu để kiểm tra.",
                    tags=["brand", "typosquat", "lookalike"],
                    attack_technique="T1656", defense_ref="D3-HD",
                ))
        return out

    def _evoked_brand(
        self, host: str, reg: str, brand_domains: dict[str, set[str]]
    ) -> Optional[tuple[str, str]]:
        labels = {lbl for lbl in host.split(".") if lbl}
        labels |= set(subdomain_labels(host))
        skel_labels = {ascii_skeleton(lbl) for lbl in labels}

        reg_name = _split_domain(reg)[0]
        reg_skel = ascii_skeleton(reg_name)

        for brand, domains in brand_domains.items():
            if len(brand) >= 4 and (brand in labels or brand in skel_labels):
                return brand, f"brand token '{brand}' appears in the host labels"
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
        limit = max(0, int(config.platform_verify.max_permutations))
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
        if not (config.platform_verify.enable_live_check and config.assistant.allow_web_search):
            return None
        try:
            import dns.resolver  # type: ignore
        except Exception:  # noqa: BLE001 — base install stays offline
            return "bỏ qua kiểm tra trực tuyến (chưa cài dnspython)"
        try:
            answers = dns.resolver.resolve(domain, "A", lifetime=config.web_live.request_timeout)
            ips = [r.to_text() for r in answers]
            if any(is_private_ip(ip) for ip in ips):
                return "bỏ qua kiểm tra trực tuyến (trỏ tới địa chỉ nội bộ)"
            return "xác nhận đã được đăng ký (có bản ghi A)"
        except Exception:  # noqa: BLE001 — NXDOMAIN / timeout / any resolver error
            return "hiện không truy cập được (có thể đang để trống hoặc chưa đăng ký)"
