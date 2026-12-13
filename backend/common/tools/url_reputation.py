from __future__ import annotations

import base64
import os
from typing import Optional
from urllib.parse import urljoin, urlsplit

from common.config import Config
from common.runtime import LOOKUP_TIMEOUT, LOOKUP_USER_AGENT, cached_lookup, http_get, http_head, http_post

VT_MIN_ENGINES = 3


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
                          headers={"X-Goog-Api-Key": key, "User-Agent": LOOKUP_USER_AGENT}, timeout=LOOKUP_TIMEOUT)
            r.raise_for_status()
            matches = r.json().get("matches", [])
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        if matches:
            return "hit", ", ".join(sorted({m.get("threatType", "UNKNOWN").lower() for m in matches}))
        return "no_match", None

    return cached_lookup("safe_browsing", url, run)


def urlhaus(url: str, host: str) -> tuple[str, Optional[str]]:
    key = os.environ.get("URLHAUS_AUTH_KEY")
    if not key:
        return "not_checked", "thiếu URLHAUS_AUTH_KEY"

    def run():
        h = {"Auth-Key": key, "User-Agent": LOOKUP_USER_AGENT}
        try:
            r = http_post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=h, timeout=LOOKUP_TIMEOUT)
            r.raise_for_status()
            data = r.json()
            if data.get("query_status") == "ok":
                return "hit", f"link phát tán mã độc ({data.get('threat') or 'malware'})"
            r = http_post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host}, headers=h, timeout=LOOKUP_TIMEOUT)
            r.raise_for_status()
            data = r.json()
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        if data.get("query_status") == "ok" and int(data.get("url_count") or 0) > 0:
            return "hit", f"host từng có {data.get('url_count')} link mã độc"
        return "no_match", None

    return cached_lookup("urlhaus", (url, host), run)


def virustotal(url: str, domain: str) -> tuple[str, Optional[str]]:
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return "not_checked", "thiếu VIRUSTOTAL_API_KEY"

    def run():
        h = {"x-apikey": key, "User-Agent": LOOKUP_USER_AGENT}
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            r = http_get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=h, timeout=LOOKUP_TIMEOUT)
            if r.status_code == 404 and domain:
                r = http_get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=h, timeout=LOOKUP_TIMEOUT)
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

    status, detail = cached_lookup("virustotal", (url, domain), run)
    if status == "hit" and int(detail.split("/")[0]) < VT_MIN_ENGINES:
        return "no_match", f"{detail} báo xấu, dưới ngưỡng {VT_MIN_ENGINES}"
    return status, detail


def expand_shortlink(url: str, config: Config) -> tuple[str, Optional[str]]:
    from common.domains import host_is_internal, registered_domain

    shorteners = {s.lower() for s in config.url.shorteners}
    current = url
    for _ in range(config.url.max_redirects):
        parts = urlsplit(current)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            return "tool_error", "scheme lạ"
        if (registered_domain(host) or host) not in shorteners:
            return ("no_match", current) if current != url else ("tool_error", "không phải link rút gọn")
        if (parts.port or (443 if parts.scheme == "https" else 80)) not in (80, 443) or host_is_internal(host):
            return "tool_error", "địa chỉ nội bộ, đã chặn"
        try:
            r = http_head(current, allow_redirects=False, timeout=config.url.request_timeout, headers={"User-Agent": LOOKUP_USER_AGENT})
            if r.status_code in (400, 403, 405, 501):
                r = http_get(current, allow_redirects=False, stream=True,
                             timeout=config.url.request_timeout, headers={"User-Agent": LOOKUP_USER_AGENT})
                r.close()
        except Exception as exc:  # noqa: BLE001
            return "tool_error", type(exc).__name__
        location = r.headers.get("Location")
        if not (300 <= r.status_code < 400 and location):
            return "tool_error", f"dịch vụ rút gọn trả {r.status_code}, link có thể đã bị khoá"
        current = urljoin(current, location)
    return "tool_error", "chuyển hướng quá nhiều lần"
