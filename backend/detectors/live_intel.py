from __future__ import annotations

import base64
import os
import re
import time
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests

from common.runtime import TTLCache, http_get, http_head, http_post
from core.config import Config

TIMEOUT = (4.0, 8.0)
UA = "SafeGuard/1.0 (+buyer-protection; lookups only)"
_CACHE_TTL = 1800.0
_cache = TTLCache(max_size=512, ttl_seconds=_CACHE_TTL)


def _cached(source: str, key: str, fn) -> tuple:
    hit = _cache.get((source, key))
    if hit is not None:
        return hit
    res = fn()
    if res[0] in ("hit", "no_match"):
        _cache.set((source, key), res, ttl_seconds=_CACHE_TTL)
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
            r = http_post("https://safebrowsing.googleapis.com/v4/threatMatches:find", json=body,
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
            r = http_post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=h, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
            if data.get("query_status") == "ok":
                return "hit", f"link phát tán mã độc ({data.get('threat') or 'malware'})"
            r = http_post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host}, headers=h, timeout=TIMEOUT)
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
            r = http_get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=h, timeout=TIMEOUT)
            if r.status_code == 404 and domain:
                r = http_get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=h, timeout=TIMEOUT)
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
        try:
            from common.runtime import prepare_vision_image
            img_bytes, _ = prepare_vision_image(data, max_dim=1280, quality=85)
        except ImportError:
            img_bytes = data
        body = {"requests": [{"image": {"content": base64.b64encode(img_bytes).decode()},
                              "features": [{"type": "WEB_DETECTION", "maxResults": 10}]}]}
        try:
            r = http_post("https://vision.googleapis.com/v1/images:annotate", json=body,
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
            r = http_head(current, allow_redirects=False, timeout=config.url.request_timeout, headers={"User-Agent": UA})
            if r.status_code in (400, 403, 405, 501):
                r = http_get(current, allow_redirects=False, stream=True,
                             timeout=config.url.request_timeout, headers={"User-Agent": UA})
                r.close()
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        location = r.headers.get("Location")
        if not (300 <= r.status_code < 400 and location):
            return "tool_error", f"dịch vụ rút gọn trả {r.status_code}, link có thể đã bị khoá"
        current = urljoin(current, location)
    return "tool_error", "chuyển hướng quá nhiều lần"


_geo = TTLCache(max_size=512, ttl_seconds=_CACHE_TTL)
_geo_last = [0.0]
_HOUSE_NO = re.compile(r"^\s*(?:số\s*)?\d+[\w/-]*\s*,?\s*", re.IGNORECASE)
_NOISE = re.compile(r"[()]|\bmới\b", re.IGNORECASE)


def _nominatim(query: str) -> Optional[dict]:
    wait = _geo_last[0] + 1.1 - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _geo_last[0] = time.monotonic()
    r = http_get("https://nominatim.openstreetmap.org/search",
                 params={"q": query, "format": "jsonv2", "countrycodes": "vn", "limit": 1,
                         "addressdetails": 1, "accept-language": "vi"},
                 headers={"User-Agent": UA}, timeout=TIMEOUT)
    r.raise_for_status()
    rows = r.json()
    return rows[0] if rows else None


def geocode(place: str) -> tuple[str, Optional[str], Optional[str], Optional[str]]:
    """(status, detail, province, province code). status: ok = found on the map, miss = not found, tool_error."""
    q = " ".join(_NOISE.sub(" ", place).split())
    norm_key = q.lower()
    cached = _geo.get(norm_key)
    if cached is not None:
        return cached
    try:
        row = _nominatim(q)
        street = _HOUSE_NO.sub("", q)
        if row is None and street != q:
            row = _nominatim(street)
    except Exception as exc:  # noqa: BLE001
        return "tool_error", type(exc).__name__, None, None
    if row is None:
        res = ("miss", None, None, None)
    else:
        a = row.get("address") or {}
        area = a.get("state") or a.get("city")
        local = a.get("suburb") or a.get("quarter") or a.get("city_district") or a.get("town") or a.get("county")
        res = ("ok", ", ".join(x for x in (local, area) if x) or None, area, a.get("ISO3166-2-lvl4"))
    _geo.set(norm_key, res, ttl_seconds=_CACHE_TTL)
    return res


_places = TTLCache(max_size=512, ttl_seconds=_CACHE_TTL)
_PLACE_FIELDS = ",".join(f"places.{f}" for f in (
    "id", "displayName", "formattedAddress", "types", "rating", "userRatingCount", "reviews", "googleMapsUri"))


def place_search(query: str) -> tuple[str, list[dict]]:
    """Google Places text search: (status, places). Uses GOOGLE_PLACE_API_KEY, falling back to GOOGLE_VISION_API_KEY."""
    place_key = os.environ.get("GOOGLE_PLACE_API_KEY")
    key = place_key or os.environ.get("GOOGLE_VISION_API_KEY")
    if not key:
        return "not_checked", []
    norm_q = " ".join((query or "").split()).lower()
    cached = _places.get(norm_q)
    if cached is not None:
        return cached
    try:
        r = http_post("https://places.googleapis.com/v1/places:searchText",
                      json={"textQuery": query, "languageCode": "vi", "regionCode": "VN", "pageSize": 3},
                      headers={"X-Goog-Api-Key": key, "X-Goog-FieldMask": _PLACE_FIELDS, "User-Agent": UA},
                      timeout=TIMEOUT)
        if r.status_code == 403:
            return "tool_error", [{
                "error": (
                    "GOOGLE_PLACE_API_KEY bị từ chối quyền (403 — cần bật Places API New)"
                    if place_key
                    else "GOOGLE_VISION_API_KEY chưa được bật Places API (New) trên Google Cloud"
                )
            }]
        if r.status_code == 429:
            return "tool_error", [{"error": "hết quota Google Places API"}]
        r.raise_for_status()
        res = ("ok", r.json().get("places", []))
    except Exception as exc:  # noqa: BLE001
        return "tool_error", [{"error": type(exc).__name__}]
    _places.set(norm_q, res, ttl_seconds=_CACHE_TTL)
    return res
