from __future__ import annotations

import re
import socket
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests

from detectors.base import BaseAnalyzer
from common.config import Config
from common.domains import (
    is_ip,
    is_private_ip,
    is_punycode,
    registered_domain,
    subdomain_labels,
)
from common.schema import Category, Finding, Severity
from common.schema import EmailArtifact, UrlItem
from common.textutils import ascii_skeleton, defang, levenshtein

_ODD_SCHEMES = {"data", "javascript", "file", "vbscript"}
_STANDARD_PORTS = {"http": 80, "https": 443, "ftp": 21}
_LURE_TOKENS = (
    "secure", "verify", "account", "review", "update", "confirm", "login",
    "signin", "billing", "invoice", "support", "portal", "recover", "unlock",
    "alert", "service", "wallet",
)
_PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


class UrlAnalyzer(BaseAnalyzer):

    name = "url_analyzer"
    category = Category.URL

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        findings: list[Finding] = self._expand_shortlinks(artifact, config)
        brands = [b.lower() for b in config.brands]

        for url in self._dedupe(artifact.urls):
            findings.extend(self._score_url(url, brands, config))

        findings.extend(self._resolve_redirects(artifact, config))
        return findings

    def _expand_shortlinks(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        from detectors.live_intel import expand_shortlink

        shorteners = {s.lower() for s in config.url.shorteners}
        out: list[Finding] = []
        for url in self._dedupe(list(artifact.urls)):
            reg = registered_domain((url.host or "").lower())
            if url.source == "expanded" or reg not in shorteners:
                continue
            link = url.href.split("://", 1)[-1]
            if not config.assistant.allow_network:
                status, landing = "not_checked", None
            else:
                status, landing = expand_shortlink(url.href, config)
            if status == "no_match":
                if landing not in {u.href for u in artifact.urls}:
                    parts = urlsplit(landing)
                    artifact.urls.append(UrlItem(href=landing, source="expanded",
                                                 host=(parts.hostname or "").lower(), scheme=parts.scheme))
                out.append(self.finding(
                    id="URL_EXPANDED", severity=Severity.INFO,
                    title=f"Link rút gọn {link} dẫn tới {urlsplit(landing).hostname}",
                    description="Chỉ hỏi dịch vụ rút gọn link, không mở trang đích.",
                    evidence={"link": link, "landing": landing, "host": reg}, confidence=1.0,
                    tags=["url", "shortener", "expanded"],
                ))
            else:
                out.append(self.finding(
                    id="URL_EXPAND_FAILED", severity=Severity.INFO,
                    title=f"Không mở được link rút gọn {link}",
                    description=landing or "Đang tắt mạng.",
                    evidence={"link": link, "status": status, "error": landing}, confidence=1.0,
                    tags=["url", "shortener", "degraded"],
                ))
        return out

    @staticmethod
    def _dedupe(urls: list[UrlItem]) -> list[UrlItem]:
        best: dict[str, UrlItem] = {}
        for u in urls:
            cur = best.get(u.href)
            if cur is None or (not cur.display_text and u.display_text):
                best[u.href] = u
        return list(best.values())

    def _score_url(self, url: UrlItem, brands: list[str], config: Config) -> list[Finding]:
        out: list[Finding] = []
        host = (url.host or "").lower() or None
        scheme = (url.scheme or "").lower() or None
        base_ev = {"href": defang(url.href), "source": url.source}
        if url.display_text:
            base_ev["display_text"] = url.display_text

        if scheme in _ODD_SCHEMES:
            out.append(self.finding(
                id="URL_DANGEROUS_SCHEME",
                severity=Severity.MEDIUM,
                title=f"Link không phải trang web ({scheme}:)",
                description=(
                    f"Link dùng giao thức '{scheme}:', có thể chứa sẵn mã chạy ngay thay vì mở một trang web."
                ),
                evidence={**base_ev, "scheme": scheme},
                confidence=0.85,
                recommendation="Đừng mở. Chỉ kiểm tra nội dung trong môi trường cách ly.",
                tags=["url", "scheme", scheme],
            ))
            return out

        if not host:
            return out

        reg = registered_domain(host)
        skel = ascii_skeleton(host)
        reg_skel = ascii_skeleton(reg) if reg else None
        brand_owned = bool(reg) and reg.split(".")[0].lower() in brands

        out.extend(self._display_mismatch(url, host, reg, base_ev))

        subs = [s.lower() for s in subdomain_labels(host)]
        matched_brands = [b for b in brands if b in subs]
        if matched_brands and reg and not brand_owned:
            out.append(self.finding(
                id="URL_BRAND_IN_SUBDOMAIN",
                severity=Severity.HIGH,
                title=f"Tên '{matched_brands[0]}' bị giấu trong tên miền phụ",
                description=(
                    f"'{matched_brands[0]}' được đặt làm tên miền phụ của tên miền không liên quan '{reg}'. Trình duyệt chỉ tin '{reg}'; tên thương hiệu đặt phía trước chỉ để đánh lừa mắt người."
                ),
                evidence={**base_ev, "host": host, "registered_domain": reg,
                          "subdomain_labels": subs, "brands_matched": matched_brands},
                confidence=0.9,
                recommendation=f"Coi đây là giả mạo {matched_brands[0]}. Đừng nhập thông tin đăng nhập.",
                tags=["url", "brand-spoof", "credential-capture", matched_brands[0]],
            ))

        if is_punycode(host):
            out.append(self.finding(
                id="URL_PUNYCODE_HOST",
                severity=Severity.MEDIUM,
                title="Tên miền dùng ký tự lạ, có thể nhái chữ giống hệt",
                description=(
                    f"Địa chỉ '{host}' dùng mã punycode (xn--). Tên miền có ký tự đặc biệt hay được đăng ký để nhái tên miền thương hiệu cho giống mắt."
                ),
                evidence={**base_ev, "host": host, "ascii_skeleton": skel},
                confidence=0.6,
                recommendation="Giải mã tên miền và so với thương hiệu mà nó đang nhái.",
                tags=["url", "idn", "punycode", "homoglyph"],
            ))

        if reg and reg_skel and reg_skel != reg and not brand_owned:
            hit = next((b for b in brands if reg_skel.split(".")[0] == ascii_skeleton(b)), None)
            if hit:
                out.append(self.finding(
                    id="URL_HOMOGLYPH_BRAND",
                    severity=Severity.HIGH,
                    title=f"Tên miền dùng chữ nhìn giống '{hit}'",
                    description=(
                        f"Tên miền '{reg}' có ký tự dễ nhầm; quy về chữ thường thì thành '{reg_skel}', trùng với thương hiệu '{hit}'. Đây là tên miền nhái cho giống mắt."
                    ),
                    evidence={**base_ev, "host": host, "registered_domain": reg,
                              "ascii_skeleton": reg_skel, "brand": hit},
                    confidence=0.85,
                    recommendation=f"Coi đây là giả mạo {hit}. Chặn và báo cáo.",
                    tags=["url", "homoglyph", "brand-spoof", hit],
                ))

        if not brand_owned:
            out.extend(self._typosquat(reg, reg_skel, brands, base_ev, host))

        if reg and reg in {s.lower() for s in config.url.shorteners}:
            out.append(self.finding(
                id="URL_SHORTENER",
                severity=Severity.MEDIUM,
                title=f"Link bị giấu sau dịch vụ rút gọn '{reg}'",
                description=(
                    f"Địa chỉ đích bị che bởi dịch vụ rút gọn link '{reg}'. Không mở thì không biết trang đích thật là gì."
                ),
                evidence={**base_ev, "host": host, "shortener": reg},
                confidence=0.5,
                recommendation=(
                    "Bật tính năng mở link rút gọn an toàn (url.allow_network + url.resolve_redirects) để xem địa chỉ đích."
                ),
                tags=["url", "shortener", "wrapper"],
            ))

        out.extend(self._anatomy(url, host, subs, base_ev))

        out.extend(self._lure_domain(reg, base_ev, host))

        return out

    def _display_mismatch(
        self, url: UrlItem, host: str, reg: Optional[str], base_ev: dict
    ) -> list[Finding]:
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
            title="Chữ hiển thị của link khác nơi link thật sự dẫn tới",
            description=(
                f"Chữ hiển thị của link là '{disp_host}' (tên miền '{disp_reg}') nhưng link thật lại đi tới '{host}' (tên miền '{reg}'). Chữ hiển thị chỉ là mồi nhử."
            ),
            evidence={**base_ev, "displayed_host": disp_host, "displayed_domain": disp_reg,
                      "href_host": host, "href_domain": reg},
            confidence=0.95,
            recommendation="Đừng bấm. Link không đi tới nơi nó ghi.",
            tags=["url", "href-mismatch", "deception"],
        )]

    def _typosquat(
        self, reg: Optional[str], reg_skel: Optional[str],
        brands: list[str], base_ev: dict, host: str,
    ) -> list[Finding]:
        if not reg or not reg_skel:
            return []
        label = reg_skel.split(".")[0]
        for brand in brands:
            brand_skel = ascii_skeleton(brand)
            if label == brand_skel:
                return []
            dist = levenshtein(label, brand_skel)
            if 1 <= dist <= 2 and abs(len(label) - len(brand_skel)) <= 2 and len(brand_skel) >= 4:
                return [self.finding(
                    id="URL_TYPOSQUAT",
                    severity=Severity.HIGH,
                    title=f"Tên miền nhái '{brand}'",
                    description=(
                        f"Tên miền '{label}' chỉ khác thương hiệu '{brand}' {dist} ký tự, đủ gần để là cố tình viết sai."
                    ),
                    evidence={**base_ev, "host": host, "registered_domain": reg,
                              "ascii_skeleton": reg_skel, "brand": brand,
                              "edit_distance": dist},
                    confidence=0.8,
                    recommendation=f"So với tên miền thật của {brand} trước khi tin.",
                    tags=["url", "typosquat", "lookalike", brand],
                )]
        return []

    def _anatomy(
        self, url: UrlItem, host: str, subs: list[str], base_ev: dict
    ) -> list[Finding]:
        out: list[Finding] = []
        href = url.href

        bare = host.strip("[]")
        if is_ip(bare):
            priv = is_private_ip(bare)
            out.append(self.finding(
                id="URL_IP_HOST",
                severity=Severity.MEDIUM,
                title="Link trỏ thẳng tới địa chỉ IP",
                description=(
                    f"Địa chỉ là IP trần ({host}){' (địa chỉ nội bộ)' if priv else ''}. Thương hiệu thật dùng tên miền, không dùng IP trần."
                ),
                evidence={**base_ev, "host": host, "is_private": priv},
                confidence=0.6,
                recommendation="Đừng tin link IP trần từ người lạ.",
                tags=["url", "ip-host", *(["private-ip"] if priv else [])],
            ))

        authority = self._authority(href)
        if authority and "@" in authority:
            userinfo = authority.rsplit("@", 1)[0]
            out.append(self.finding(
                id="URL_USERINFO_AUTHORITY",
                severity=Severity.HIGH,
                title="Link chèn chữ đánh lừa trước tên miền thật",
                description=(
                    f"Phần trước địa chỉ thật '{host}' có chứa '{userinfo}@'. Trình duyệt bỏ qua mọi thứ trước dấu '@', nên phần đó chỉ để link trông giống tên miền uy tín."
                ),
                evidence={**base_ev, "host": host, "userinfo": userinfo},
                confidence=0.85,
                recommendation="Đọc địa chỉ nằm BÊN PHẢI dấu '@'. Phần còn lại là ngụy trang.",
                tags=["url", "userinfo", "deception"],
            ))

        if len(subs) >= 4:
            out.append(self.finding(
                id="URL_EXCESSIVE_SUBDOMAINS",
                severity=Severity.LOW,
                title="Tên miền có quá nhiều tầng",
                description=(
                    f"Địa chỉ có {len(subs)} tầng tên miền phụ ({'.'.join(subs)}), kiểu dùng để vùi tên miền thật hoặc nhồi tên thương hiệu vào."
                ),
                evidence={**base_ev, "host": host, "subdomain_labels": subs},
                confidence=0.5,
                tags=["url", "subdomains"],
            ))

        port = self._port(href)
        scheme = (url.scheme or "").lower()
        if port is not None and _STANDARD_PORTS.get(scheme) != port:
            out.append(self.finding(
                id="URL_NONSTANDARD_PORT",
                severity=Severity.LOW,
                title=f"Link dùng cổng lạ ({port})",
                description=(
                    f"Link dùng cổng {port} qua {scheme or 'giao thức không rõ'}, bất thường với trang của thương hiệu công khai."
                ),
                evidence={**base_ev, "host": host, "port": port, "scheme": scheme},
                confidence=0.45,
                tags=["url", "port"],
            ))

        if _PERCENT_HEX_RE.search(host):
            out.append(self.finding(
                id="URL_ENCODED_HOST",
                severity=Severity.MEDIUM,
                title="Tên miền bị mã hóa ký tự",
                description=(
                    f"Địa chỉ '{host}' chứa ký tự mã hóa phần trăm, một mẹo để che địa chỉ thật khỏi người nhìn lướt."
                ),
                evidence={**base_ev, "host": host},
                confidence=0.6,
                tags=["url", "obfuscation", "encoding"],
            ))
        return out

    def _lure_domain(self, reg: Optional[str], base_ev: dict, host: str) -> list[Finding]:
        if not reg:
            return []
        label = ascii_skeleton(reg).split(".")[0]
        tokens = [t for t in _LURE_TOKENS if t in label]
        if len(tokens) < 2:
            return []
        return [self.finding(
            id="URL_LURE_DOMAIN",
            severity=Severity.MEDIUM,
            title="Tên miền ghép từ các từ dụ đăng nhập",
            description=(
                f"Tên miền '{reg}' được ghép từ các từ mồi về tài khoản, xác minh ({', '.join(tokens)}). Dịch vụ thật hiếm khi đăng ký tên miền chung chung kiểu 'secure-account-verify'."
            ),
            evidence={**base_ev, "host": host, "registered_domain": reg,
                      "lure_tokens": tokens},
            confidence=0.5,
            recommendation="Đừng tin các tên miền chung chung kiểu xác minh tài khoản.",
            tags=["url", "lure", "credential-capture"],
        )]

    def _resolve_redirects(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        ucfg = config.url
        if not (ucfg.allow_network and ucfg.resolve_redirects and config.assistant.allow_network):
            return []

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
                    try:
                        is_ip(host.strip("[]")) or socket.getaddrinfo(host, None)
                        blocked = ("internal", host)
                    except Exception:  # noqa: BLE001 — unresolvable is not internal: say so, don't dial
                        out.append(self.finding(
                            id="URL_REDIRECT_ERROR", severity=Severity.INFO,
                            title="Không mở được chuỗi chuyển hướng",
                            description=f"Không phân giải được tên miền '{host}'.",
                            evidence={"href": fanged, "error": "unresolvable"},
                            confidence=1.0, tags=["url", "redirect", "network-error"],
                        ))
                        blocked = ("error", host)
                    break
                try:
                    resp = requests.head(current, allow_redirects=False, timeout=ucfg.request_timeout)
                except Exception as exc:  # noqa: BLE001 — network is best-effort
                    out.append(self.finding(
                        id="URL_REDIRECT_ERROR", severity=Severity.INFO,
                        title="Không mở được chuỗi chuyển hướng",
                        description=f"Hỏi địa chỉ của link thất bại: {type(exc).__name__}.",
                        evidence={"href": fanged, "error": type(exc).__name__},
                        confidence=1.0, tags=["url", "redirect", "network-error"],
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
                    title="Link chuyển hướng vào địa chỉ nội bộ, đã chặn",
                    description=(
                        f"Một bước chuyển hướng của link trỏ tới '{blocked[1]}', là địa chỉ nội bộ. Hệ thống đã từ chối kết nối. Link chuyển hướng vào mạng nội bộ là dấu hiệu của bẫy tấn công."
                    ),
                    evidence={"href": fanged, "blocked_host": blocked[1]},
                    confidence=0.8,
                    recommendation="Chỉ mở link này trong môi trường cách ly.",
                    tags=["url", "redirect", "ssrf", "blocked"],
                ))
            elif blocked and blocked[0] == "host":
                out.append(self.finding(
                    id="URL_REDIRECT_BLOCKED_HOST", severity=Severity.MEDIUM,
                    title="Link chuyển hướng ra ngoài danh sách cho phép, đã dừng",
                    description=(
                        f"Chuỗi chuyển hướng cố đi tới '{blocked[1]}', không nằm trong danh sách được phép, nên dừng ở đó."
                    ),
                    evidence={"href": fanged, "blocked_host": blocked[1]},
                    confidence=0.5, tags=["url", "redirect", "allowlist"],
                ))

            if excessive:
                out.append(self.finding(
                    id="URL_REDIRECT_EXCESSIVE", severity=Severity.MEDIUM,
                    title="Link chuyển hướng quá nhiều lần",
                    description=(f"Link chuyển hướng quá {ucfg.max_redirects} lần, vượt giới hạn."),
                    evidence={"href": fanged, "max_redirects": ucfg.max_redirects},
                    confidence=0.6, tags=["url", "redirect"],
                ))

            if final_host and final_host != host0 and not blocked:
                out.append(self.finding(
                    id="URL_REDIRECT_LANDING", severity=Severity.MEDIUM,
                    title="Link chuyển hướng sang tên miền khác",
                    description=(
                        f"Link chuyển hướng (chỉ hỏi địa chỉ, không mở trang) từ '{host0}' sang một địa chỉ đích khác '{final_host}'."
                    ),
                    evidence={"href": fanged, "landing_host": final_host,
                              "landing_domain": registered_domain(final_host)},
                    confidence=0.7,
                    recommendation="Đánh giá địa chỉ đích, không phải link bọc ngoài.",
                    tags=["url", "redirect", "landing"],
                ))
        return out

    @staticmethod
    def _host_is_internal(host: str) -> bool:
        bare = host.strip("[]")
        if is_ip(bare):
            return is_private_ip(bare)
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:  # noqa: BLE001 — unresolvable -> unsafe
            return True
        return any(is_private_ip(info[4][0]) for info in infos)

    @staticmethod
    def _host_from_text(text: str) -> Optional[str]:
        text = text.strip()
        if "://" in text:
            host = urlsplit(text).hostname
            return host.lower() if host else None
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
        m = re.search(r":(\d{1,5})$", hostport)
        return int(m.group(1)) if m else None
