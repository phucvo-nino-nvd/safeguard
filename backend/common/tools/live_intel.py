from __future__ import annotations

from typing import Optional
from urllib.parse import urljoin, urlsplit

from common.config import Config
from common.runtime import LOOKUP_USER_AGENT, http_get, http_head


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
