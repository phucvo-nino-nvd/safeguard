"""Domain / host utilities shared by the header and URL analyzers.

Uses ``tldextract`` when installed (accurate, PSL-backed); otherwise falls back to a
compact built-in public-suffix table. The fallback is intentionally small but covers the
multi-label suffixes that matter for lookalike detection (``co.uk``, ``com.au`` ...), so
``a.paypal.co.uk`` and ``paypal.co.uk`` both reduce to the same registered domain.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Optional

# Compact multi-label public suffixes for the no-dependency fallback.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "or.jp", "ne.jp", "go.jp", "ac.jp",
    "com.br", "net.br", "gov.br", "org.br",
    "co.in", "net.in", "org.in", "gov.in", "firm.in",
    "com.mx", "com.ar", "com.co", "com.tr", "com.cn", "com.hk", "com.sg",
    "co.za", "co.nz", "co.kr", "co.id", "co.th",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn", "info.vn", "biz.vn", "name.vn",
}
_PUNYCODE_RE = re.compile(r"(^|\.)xn--", re.IGNORECASE)


def is_ip(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def is_private_ip(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return (
            (not ip.is_global)
            or ip.is_multicast
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def domain_of_email(addr: Optional[str]) -> Optional[str]:
    if not addr or "@" not in addr:
        return None
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".") or None


FREEMAIL = {
    "gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com",
    "yahoo.com", "yahoo.com.vn", "protonmail.com", "proton.me", "gmx.com", "icloud.com",
    "mail.com", "aol.com", "yandex.com", "zoho.com",
}


def email_domains(emails: list[str]) -> list[str]:
    doms = (registered_domain(domain_of_email(e)) for e in emails)
    return list(dict.fromkeys(d for d in doms if d and d not in FREEMAIL))


@lru_cache(maxsize=1)
def _tld():
    import tldextract  # type: ignore

    return tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


@lru_cache(maxsize=4096)
def registered_domain(host: Optional[str]) -> Optional[str]:
    """Return the registrable domain (eTLD+1) for a host, e.g. ``a.b.paypal.co.uk`` -> ``paypal.co.uk``."""
    if not host:
        return None
    host = host.strip().strip(".").lower()
    if not host or is_ip(host):
        return host or None

    try:  # accurate path when the optional dependency is present
        ext = _tld()(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return ext.domain or None
    except ImportError:
        pass

    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    last_three = ".".join(labels[-3:])
    if last_two in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    if last_three in _MULTI_SUFFIXES and len(labels) >= 4:
        return ".".join(labels[-4:])
    return last_two


def subdomain_labels(host: Optional[str]) -> list[str]:
    """Labels to the left of the registered domain (the attacker-controlled prefix)."""
    if not host:
        return []
    reg = registered_domain(host)
    if not reg or host == reg:
        return []
    prefix = host[: -(len(reg) + 1)] if host.endswith(reg) else host
    return [p for p in prefix.split(".") if p]


def is_punycode(host: Optional[str]) -> bool:
    return bool(host and _PUNYCODE_RE.search(host))
