from __future__ import annotations

import base64
import os
from typing import Optional

from common.runtime import LOOKUP_TIMEOUT, LOOKUP_USER_AGENT, cached_lookup, http_get, http_post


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

    return cached_lookup("urlhaus", url, run)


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

    return cached_lookup("virustotal", url, run)
