"""Threat-intel analyzer: cross-check the artifact's indicators against reputation data.

Thin analyzer over :class:`~common.threat_feeds.ThreatIntelStore`. It pulls the domains,
URLs and IPs out of any artifact (email, OCR'd chat, web) and asks the offline-first store for
their reputation. Malicious hits are strong signals; allowlist hits are informational (they
never *lower* the score — structure still rules); unresolvable IPs are reported as such, never
as clean. Optional keyed APIs and geo-IP enrich but are never required.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from core.domains import domain_of_email, email_domains, registered_domain
from detectors.schema import Category, Finding, Severity
from intake.schema import EmailArtifact
from core.textutils import defang, fold_vi
from detectors import live_intel
from investigator.websearch import web_search
from common.threat_feeds import ThreatIntelStore, normalize_phone

_LIVE = {
    "safe_browsing": lambda d: (Severity.CRITICAL, "Google Safe Browsing báo link này nguy hiểm"),
    "urlhaus": lambda d: (Severity.HIGH, "URLhaus ghi nhận link/host này phát tán mã độc"),
    "virustotal": lambda d: (Severity.HIGH if int(d.split("/")[0]) >= 3 else Severity.MEDIUM,
                             "VirusTotal có engine đánh dấu link này độc hại"),
}


_WEB_MAX = 4
_REPORT_CONFIDENCE = 0.4
_SCAM_WORDS = re.compile(r"lừa|lua dao|scam|cảnh báo|canh bao|bóc phốt|boc phot|tố cáo|to cao", re.IGNORECASE)


_COMPLAINT = re.compile(r"lua|scam|canh bao|boc phot|to cao|khong giao|khong nhan|hang gia|hang dom|mat coc|chan so|"
                        r"block|bom hang|khong tra|treo dau de")
_STREET = re.compile(r"\d+[\w/-]*\s+[^,()]+")
_STREET_WORDS = {"duong", "pho", "so", "d", "hem", "ngo", "kiet"}


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", fold_vi(text)[0].lower()))


def _mentions(text: str, key: str, kind: str) -> bool:
    found = key in re.sub(r"\D", "", text) if kind == "phone" else key in text.lower()
    return found and bool(_SCAM_WORDS.search(text))


class _Recorded:
    def __init__(self, store: ThreatIntelStore):
        self.store = store
        self.seen: dict[str, str] = {}

    def _keep(self, value, rep: dict) -> dict:
        if value:
            self.seen[value.lower()] = rep["reputation"]
        return rep

    def lookup_domain(self, value):
        return self._keep(value, self.store.lookup_domain(value))

    def lookup_url(self, value):
        return self._keep(value, self.store.lookup_url(value))

    def lookup_ip(self, value):
        return self._keep(value, self.store.lookup_ip(value))

    def lookup_phone(self, value):
        rep = self.store.lookup_phone(value)
        if value:
            self.seen[value.lower()] = rep["reputation"]
        norm = normalize_phone(value)
        if norm:
            self.seen[norm] = rep["reputation"]
        return rep


class ThreatIntelAnalyzer(BaseAnalyzer):
    name = "threat_intel"
    category = Category.INTEL

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        store = ThreatIntelStore(config)
        out: list[Finding] = []
        try:
            store.connect()
        except Exception as exc:  # noqa: BLE001 — DB issues must not break analysis
            reason = f"lỗi CSDL danh sách cảnh báo: {type(exc).__name__}"
            return [self.finding(
                id="INTEL_SKIPPED", severity=Severity.INFO,
                title="Bỏ qua tra cứu bổ sung",
                description=reason,
                evidence={"enable": "chạy đồng bộ Threat Feeds và giữ tệp data/scop3_intel.sqlite có quyền ghi"},
                confidence=1.0, tags=["intel", "degraded"],
            )]

        rec = _Recorded(store)
        try:
            out.extend(self._check_domains(artifact, rec))
            out.extend(self._check_urls(artifact, rec, config))
            out.extend(self._check_ips(artifact, rec))
            out.extend(self._check_phones(artifact, rec))
            for addr in [artifact.return_path, *artifact.reply_to, *artifact.emails]:
                rec.lookup_domain(registered_domain(domain_of_email(addr)))
        finally:
            store.close()
        out.extend(self._image_web(artifact))
        out.extend(self._image_vision(artifact))
        out.extend(self._web_reports(artifact, config))
        out.extend(self._address_reports(artifact, config))

        if not out:
            out.append(self.finding(
                id="INTEL_NO_HITS", severity=Severity.INFO,
                title="Không có trong danh sách cảnh báo",
                description="Không thông tin nào trích được khớp với danh sách cảnh báo lưu trên máy.",
                evidence={}, confidence=1.0, tags=["intel"],
                defense_ref="D3-DNRA",
            ))
        if rec.seen:
            out.append(self.finding(
                id="INTEL_LOOKUPS", severity=Severity.INFO,
                title="Tra danh sách cảnh báo trên máy",
                description="Mọi thông tin đã tra trong danh sách cảnh báo và kết quả của từng cái.",
                evidence={"reputation": rec.seen}, confidence=1.0, tags=["intel"],
            ))
        return out

    def _web_reports(self, artifact, config) -> list[Finding]:
        ac = config.assistant
        targets = [("phone", v) for v in dict.fromkeys(artifact.phones)]
        targets += [("email", v) for v in dict.fromkeys(artifact.emails)]
        if not targets:
            return []
        if not (ac.allow_network and ac.allow_web_search):
            return [self._web_report(kind, value, "not_checked", "tìm web đang tắt", []) for kind, value in targets[:_WEB_MAX]]

        def run(target):
            kind, value = target
            key = re.sub(r"\D", "", value) if kind == "phone" else value.lower()
            results = web_search(f"{key} lừa đảo", config)
            if not results:
                return self._web_report(kind, value, "tool_error", "không có kết quả hoặc tìm kiếm lỗi", [])
            relevant = [r for r in results if _mentions(f"{r['title']} {r['snippet']}", key, kind)]
            if relevant:
                return self._web_report(kind, value, "hit", f"{len(relevant)} trang nhắc tới kèm 'lừa đảo'", relevant)
            return self._web_report(kind, value, "no_match", "không thấy trang nào nhắc tới kèm 'lừa đảo'", [])

        with ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(run, targets[:_WEB_MAX]))

    def _address_reports(self, artifact, config) -> list[Finding]:
        if not artifact.addresses:
            return []
        if not config.assistant.allow_network:
            return [self._address(p, "geocode", "not_checked", "tắt mạng") for p in artifact.addresses]
        out: list[Finding] = []
        for p in artifact.addresses:
            status, detail, area, code = live_intel.geocode(p)
            out.append(self._address(p, "geocode", status, detail, area=area, code=code))
            if _STREET.search(p):
                out.append(self._shop(p))
        return out

    def _shop(self, place: str) -> Finding:
        status, found = live_intel.place_search(place)
        if status != "ok":
            return self._address(place, "place_reviews", status, found[0].get("error") if found else None)
        want = _words(_STREET.search(place).group(0)) - _STREET_WORDS
        shop = next((x for x in found if {"establishment", "point_of_interest"} & set(x.get("types", []))
                     and want <= _words(x.get("formattedAddress", ""))), None)
        if shop is None:
            return self._address(place, "place_reviews", "miss", "không thấy cửa hàng nào ở địa chỉ này trên Google Maps")
        reviews = [f"{r.get('rating', '?')}★ {r.get('relativePublishTimeDescription', '')}: "
                   f"{(r.get('originalText') or r.get('text') or {}).get('text', '').strip()}"
                   for r in shop.get("reviews", [])]
        bad = [r for r in reviews if _COMPLAINT.search(fold_vi(r)[0].lower())]
        rating, count = shop.get("rating"), shop.get("userRatingCount") or 0
        name = (shop.get("displayName") or {}).get("text", "?")
        stars = f"{rating}★ ({count} đánh giá)" if rating is not None else "chưa có đánh giá"
        return self._address(place, "place_reviews",
                             "hit" if bad or (rating is not None and rating < 3 and count >= 3) else "no_match",
                             f"{name}: {stars}" + (f", {len(bad)} bình luận than phiền" if bad else ""),
                             reviews=reviews, url=shop.get("googleMapsUri"))

    def _address(self, place: str, check: str, status: str, detail, **extra) -> Finding:
        scored = check == "place_reviews" and status == "hit"
        return self.finding(
            id="INTEL_ADDRESS", severity=Severity.MEDIUM if scored else Severity.INFO,
            title="Cửa hàng ở địa chỉ người bán bị than phiền trên Google Maps" if scored else f"Địa chỉ: {place}",
            description=(f"{detail}. Bình luận trên Google Maps là lời kể chưa xác minh, và chưa chắc người bán "
                         "chính là cửa hàng này." if scored else
                         "Tra địa chỉ trên bản đồ và Google Maps: chỉ để đối chiếu, không tính điểm."),
            evidence={"target": place, "check": check, "status": status, "detail": detail,
                      "matched_phrases": [place] if scored else [], **extra},
            confidence=_REPORT_CONFIDENCE if scored else 1.0, tags=["intel", "online", "address"],
            recommendation="Đọc các bình luận trên Google Maps và hỏi người bán về chúng trước khi trả tiền." if scored else None,
        )

    def _web_report(self, kind: str, value: str, status: str, detail: str, results: list[dict]) -> Finding:
        scored = status == "hit"
        return self.finding(
            id="INTEL_WEB_SEARCH", severity=Severity.MEDIUM if scored else Severity.INFO,
            title=f"Có trang web nhắc {value} kèm 'lừa đảo'" if scored else f"Tìm web: {value}",
            description=(f"{detail}. Đây là lời kể chưa xác minh: có thể trùng số hoặc bị tố oan, nên chỉ cộng ít điểm."
                         if scored else "Kết quả tìm '<giá trị> lừa đảo' trên web: lời kể chưa xác minh, không tính điểm."),
            evidence={"target": value, "kind": kind, "status": status, "detail": detail,
                      "matched_phrases": [value] if scored else [],
                      "results": [{"title": r["title"], "url": defang(r["url"])} for r in results[:3]]},
            confidence=_REPORT_CONFIDENCE if scored else 1.0, tags=["intel", "online", "web-search"],
            recommendation="Mở các trang đó đọc kỹ nội dung tố cáo trước khi giao dịch." if scored else None,
        )

    # ------------------------------------------------------------------ #
    def _check_domains(self, artifact, store) -> list[Finding]:
        out: list[Finding] = []
        seen: set[str] = set()
        candidates = [registered_domain(u.host) for u in artifact.urls if u.host]
        candidates.append(registered_domain(domain_of_email(artifact.from_addr)))
        candidates += email_domains(artifact.emails)
        for dom in candidates:
            if not dom or dom in seen:
                continue
            seen.add(dom)
            rep = store.lookup_domain(dom)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_DOMAIN", severity=Severity.HIGH,
                    title=f"Tên miền '{dom}' nằm trong danh sách lừa đảo",
                    description=f"'{dom}' khớp với danh sách cảnh báo ({rep['detail']}).",
                    evidence={"domain": dom, "sources": rep["sources"]},
                    confidence=0.85, recommendation="Chặn và báo cáo. Coi mọi link là nguy hiểm.",
                    tags=["intel", "reputation", "domain"], attack_technique="T1566.002",
                    defense_ref="D3-DNRA",
                ))
        return out

    def _check_urls(self, artifact, store, config) -> list[Finding]:
        out: list[Finding] = []
        for u in artifact.urls:
            rep = store.lookup_url(u.href)
            dom = store.lookup_domain(u.host)
            if rep["reputation"] == "malicious" and dom["reputation"] != "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_URL", severity=Severity.HIGH,
                    title="Link nằm trong danh sách cảnh báo",
                    description=f"Link bị đánh dấu độc hại ({rep.get('detail') or 'có trong danh sách'}).",
                    evidence={"href": defang(u.href), "sources": rep["sources"]},
                    confidence=0.85, tags=["intel", "reputation", "url"],
                    attack_technique="T1566.002", defense_ref="D3-URLA",
                ))
        return out + self._live(artifact, config)

    def _live(self, artifact, config) -> list[Finding]:
        hrefs = list(dict.fromkeys(u.href for u in artifact.urls if u.host))
        url_doms = {registered_domain(urlsplit(h).hostname) for h in hrefs}
        hrefs += [f"http://{d}/" for d in email_domains(artifact.emails) if d not in url_doms]
        if not hrefs:
            return []

        def run(task):
            href, src = task
            host = (urlsplit(href).hostname or "").lower()
            if not config.assistant.allow_network:
                return "not_checked", "tắt mạng"
            if src == "safe_browsing":
                return live_intel.safe_browsing(href)
            if src == "urlhaus":
                return live_intel.urlhaus(href, host)
            return live_intel.virustotal(href, registered_domain(host) or host)

        tasks = [(h, s) for h in hrefs for s in _LIVE]
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = dict(zip(tasks, pool.map(run, tasks)))
        out: list[Finding] = []
        for href in hrefs:
            host = (urlsplit(href).hostname or "").lower()
            checks = {s: list(results[(href, s)]) for s in _LIVE}
            out.append(self.finding(
                id="INTEL_LIVE", severity=Severity.INFO,
                title=f"Tra cứu trực tuyến cho {defang(href)}",
                description="Tra Google Safe Browsing, URLhaus và VirusTotal (không mở trang này).",
                evidence={"href": defang(href), "domain": registered_domain(host) or host, "checks": checks},
                confidence=1.0, tags=["intel", "online"], defense_ref="D3-URLA",
            ))
            for src, (status, detail) in checks.items():
                if status != "hit":
                    continue
                severity, title = _LIVE[src](detail)
                out.append(self.finding(
                    id=f"INTEL_{src.upper()}", severity=severity, title=title,
                    description=f"{title}: {detail}.",
                    evidence={"href": defang(href), "host": host, "detail": detail},
                    confidence=0.95, recommendation="Không mở link này, không nhập thông tin hay chuyển tiền.",
                    tags=["intel", "online", src], attack_technique="T1566.002", defense_ref="D3-URLA",
                ))
        return out

    def _image_web(self, artifact) -> list[Finding]:
        web = artifact.image_web
        if not web:
            return []
        out = [self.finding(
            id="INTEL_REVERSE_IMAGE", severity=Severity.INFO,
            title="Tìm ngược ảnh sản phẩm (Google Vision)",
            description="Ảnh được tìm trên web; trang người bán gửi không được mở.",
            evidence=dict(web), confidence=1.0, tags=["intel", "online", "image"],
        )]
        if web["status"] == "hit":
            pages = web.get("pages") or []
            out.append(self.finding(
                id="IMAGE_FOUND_ONLINE", severity=Severity.MEDIUM,
                title="Ảnh sản phẩm đã có trên mạng",
                description=(f"Ảnh người bán gửi đã xuất hiện ở nơi khác ({web['detail']})"
                             + (f", ví dụ: {', '.join(defang(p) for p in pages[:3])}" if pages else "")
                             + ". Có thể là ảnh lấy của shop khác hoặc ảnh của hãng, không phải ảnh tự chụp."),
                evidence={"pages": [defang(p) for p in pages], "detail": web["detail"]},
                confidence=0.8,
                recommendation="Yêu cầu người bán quay video hoặc chụp hàng kèm giấy ghi tên bạn và ngày hôm nay.",
                tags=["intel", "online", "image", "stolen-photo"],
            ))
        return out

    def _image_vision(self, artifact) -> list[Finding]:
        """Emit INFO vision inspection finding and score only explicit authenticity flags."""
        vis = getattr(artifact, "product_vision", None)
        if not vis:
            return []
        out = [self.finding(
            id="INTEL_PRODUCT_VISION",
            severity=Severity.INFO,
            title="Kiểm tra ảnh sản phẩm bằng AI Vision",
            description="Phân tích ngoại trang, góc chụp còn thiếu và dấu hiệu ảnh mạng/chụp lại màn hình.",
            evidence=dict(vis),
            confidence=1.0,
            tags=["intel", "online", "image", "vision"],
        )]
        flags = [str(x) for x in (vis.get("authenticity_flags") or []) if x]
        if vis.get("status") == "ok" and flags:
            out.append(self.finding(
                id="IMAGE_STOCK_SUSPECT",
                severity=Severity.MEDIUM,
                title="Ảnh sản phẩm có dấu hiệu ảnh mạng / chụp lại màn hình",
                description=f"AI Vision phát hiện dấu hiệu ảnh không tự chụp: {', '.join(flags)}.",
                evidence={
                    "authenticity_flags": flags,
                    "item_detected": vis.get("item_detected", ""),
                    "model": vis.get("model"),
                },
                confidence=0.65,
                recommendation="Yêu cầu người bán chụp ảnh thật cầm tay hoặc quay video kèm giấy ghi tên bạn và ngày hôm nay.",
                tags=["intel", "online", "image", "vision"],
            ))
        return out

    def _check_ips(self, artifact, store) -> list[Finding]:
        out: list[Finding] = []
        for ip in dict.fromkeys(h.from_ip for h in artifact.received_chain if h.from_ip):
            rep = store.lookup_ip(ip)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_IP", severity=Severity.HIGH,
                    title=f"IP gửi {ip} có tiếng xấu",
                    description=f"{ip} bị đánh dấu trong danh sách cảnh báo ({rep['detail']}).",
                    evidence={"ip": ip, "sources": rep["sources"]},
                    confidence=0.8, tags=["intel", "reputation", "ip"], defense_ref="D3-IPR",
                ))
        return out

    def _check_phones(self, artifact, rec: _Recorded) -> list[Finding]:
        """Check extracted phones against the offline blacklist and abnormal prefix rules."""
        out: list[Finding] = []
        for phone in dict.fromkeys(artifact.phones):
            rep = rec.lookup_phone(phone)
            if rep["reputation"] == "malicious":
                out.append(self.finding(
                    id="INTEL_MALICIOUS_PHONE",
                    severity=Severity.HIGH,
                    title=f"Số điện thoại '{phone}' nằm trong danh sách lừa đảo",
                    description=f"Số điện thoại {phone} khớp danh sách cảnh báo lừa đảo nội bộ ({rep['detail']}).",
                    evidence={
                        "phone": phone,
                        "normalized": normalize_phone(phone),
                        "sources": rep["sources"],
                        "matched_phrases": [phone],
                    },
                    confidence=0.85,
                    recommendation="Dừng giao dịch, không chuyển tiền hay cung cấp mã OTP cho số điện thoại này.",
                    tags=["intel", "reputation", "phone"],
                ))
            compact = re.sub(r"[\s.\-()]+", "", phone.strip())
            digits = re.sub(r"\D", "", compact)
            if compact.startswith("+") and not compact.startswith("+84"):
                out.append(self.finding(
                    id="INTEL_PHONE_ABNORMAL_PREFIX",
                    severity=Severity.LOW,
                    title=f"Số điện thoại quốc tế ngoài Việt Nam ({phone})",
                    description="Giao dịch nội địa nhưng dùng đầu số quốc tế ngoài +84 — cần xác minh kỹ danh tính người liên hệ.",
                    evidence={"phone": phone, "reason": "international_non_vn", "matched_phrases": [phone]},
                    confidence=0.4,
                    recommendation="Xác minh rõ lý do dùng số nước ngoài trước khi chuyển tiền.",
                    tags=["intel", "phone", "prefix"],
                ))
            elif digits.startswith("1900"):
                out.append(self.finding(
                    id="INTEL_PHONE_ABNORMAL_PREFIX",
                    severity=Severity.LOW,
                    title=f"Đầu số tổng đài thu cước 1900 ({phone})",
                    description="Đầu số 1900 tính cước theo phút và hay bị lợi dụng giả danh hỗ trợ — kiểm tra lại hotline chính thức.",
                    evidence={"phone": phone, "reason": "premium_1900", "matched_phrases": [phone]},
                    confidence=0.4,
                    recommendation="Không gọi lại số 1900 lạ từ tin nhắn; tra hotline trên trang chính thức.",
                    tags=["intel", "phone", "prefix"],
                ))
        return out
