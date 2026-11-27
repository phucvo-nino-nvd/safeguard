from __future__ import annotations

import base64
import os
import time
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests

from core.config import Config

TIMEOUT = (4.0, 8.0)
UA = "SafeGuard/1.0 (+buyer-protection; lookups only)"
_TTL = 3600.0
_cache: dict[tuple[str, str], tuple[float, tuple[str, Optional[str]]]] = {}


def _cached(source: str, key: str, fn) -> tuple:
    hit = _cache.get((source, key))
    if hit and time.monotonic() - hit[0] < _TTL:
        return hit[1]
    res = fn()
    if res[0] in ("hit", "no_match"):
        _cache[(source, key)] = (time.monotonic(), res)
    return res


def safe_browsing(url: str) -> tuple[str, Optional[str]]:
    key = os.environ.get("SAFE_BROWSING_API_KEY")
    if not key:
        return "not_checked", "thiếu SAFE_BROWSING_API_KEY"

    def run():
        body = {
            "client": {"clientId": "safeguard", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", json=body,
                              headers={"X-Goog-Api-Key": key, "User-Agent": UA}, timeout=TIMEOUT)
            r.raise_for_status()
            matches = r.json().get("matches", [])
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        if matches:
            return "hit", ", ".join(sorted({m.get("threatType", "UNKNOWN").lower() for m in matches}))
        return "no_match", None

    return _cached("safe_browsing", url, run)


def urlhaus(url: str, host: str) -> tuple[str, Optional[str]]:
    key = os.environ.get("URLHAUS_AUTH_KEY")
    if not key:
        return "not_checked", "thiếu URLHAUS_AUTH_KEY"

    def run():
        h = {"Auth-Key": key, "User-Agent": UA}
        try:
            r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=h, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
            if data.get("query_status") == "ok":
                return "hit", f"link phát tán mã độc ({data.get('threat') or 'malware'})"
            r = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host}, headers=h, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        if data.get("query_status") == "ok" and int(data.get("url_count") or 0) > 0:
            return "hit", f"host từng có {data.get('url_count')} link mã độc"
        return "no_match", None

    return _cached("urlhaus", url, run)


def virustotal(url: str, domain: str) -> tuple[str, Optional[str]]:
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return "not_checked", "thiếu VIRUSTOTAL_API_KEY"

    def run():
        h = {"x-apikey": key, "User-Agent": UA}
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=h, timeout=TIMEOUT)
            if r.status_code == 404 and domain:
                r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=h, timeout=TIMEOUT)
            if r.status_code == 404:
                return "no_match", "VirusTotal chưa có dữ liệu"
            if r.status_code == 429:
                return "tool_error", "hết quota miễn phí"
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values() if isinstance(v, int))
        return ("hit" if bad else "no_match"), f"{bad}/{total} engine"

    return _cached("virustotal", url, run)


def reverse_image(data: bytes, sha256: str) -> tuple[str, Optional[str], list[str]]:
    key = os.environ.get("GOOGLE_VISION_API_KEY")
    if not key:
        return "not_checked", "thiếu GOOGLE_VISION_API_KEY", []

    def run():
        body = {"requests": [{"image": {"content": base64.b64encode(data).decode()},
                              "features": [{"type": "WEB_DETECTION", "maxResults": 10}]}]}
        try:
            r = requests.post("https://vision.googleapis.com/v1/images:annotate", json=body,
                              headers={"X-Goog-Api-Key": key, "User-Agent": UA}, timeout=(4.0, 20.0))
            if r.status_code == 403:
                return "tool_error", "key chưa được bật Cloud Vision API", []
            r.raise_for_status()
            res = r.json()["responses"][0]
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__, []
        if "error" in res:
            return "tool_error", res["error"].get("message", "lỗi Vision"), []
        web = res.get("webDetection", {})
        pages = [p["url"] for p in web.get("pagesWithMatchingImages", []) if p.get("url")]
        full = len(web.get("fullMatchingImages", []))
        if not pages and not full:
            return "no_match", None, []
        return "hit", f"{len(pages)} trang, {full} ảnh trùng hoàn toàn", pages[:5]

    return _cached("reverse_image", sha256, run)


def expand_shortlink(url: str, config: Config) -> tuple[str, Optional[str]]:
    from core.domains import registered_domain
    from detectors.analyzers.url_analyzer import UrlAnalyzer

    shorteners = {s.lower() for s in config.url.shorteners}
    current = url
    for _ in range(config.url.max_redirects):
        parts = urlsplit(current)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            return "tool_error", "scheme lạ"
        if (registered_domain(host) or host) not in shorteners:
            return ("no_match", current) if current != url else ("tool_error", "không phải link rút gọn")
        if (parts.port or (443 if parts.scheme == "https" else 80)) not in (80, 443) or UrlAnalyzer._host_is_internal(host):
            return "tool_error", "địa chỉ nội bộ, đã chặn"
        try:
            r = requests.head(current, allow_redirects=False, timeout=config.url.request_timeout, headers={"User-Agent": UA})
            if r.status_code in (400, 403, 405, 501):
                r = requests.get(current, allow_redirects=False, stream=True,
                                 timeout=config.url.request_timeout, headers={"User-Agent": UA})
                r.close()
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        location = r.headers.get("Location")
        if not (300 <= r.status_code < 400 and location):
            return "tool_error", f"dịch vụ rút gọn trả {r.status_code}, link có thể đã bị khoá"
        current = urljoin(current, location)
    return "tool_error", "chuyển hướng quá nhiều lần"
