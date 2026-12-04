from __future__ import annotations

import email
import email.policy
import hashlib
import re
from datetime import datetime, timezone
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable, Optional, Union

from common.schema import Attachment, AuthCheck, AuthResults, EmailArtifact, InlineImage, ReceivedHop, UrlItem


_URL_RE = re.compile(
    r"""(?xi)\b(
        (?:https?://|ftp://|www\.)
        [^\s<>"'\)\]}]+
    )""",
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_AR_METHOD_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_RECV_FROM_RE = re.compile(r"from\s+([^\s;]+)", re.IGNORECASE)
_RECV_BY_RE = re.compile(r"\bby\s+([^\s;]+)", re.IGNORECASE)
_RECV_WITH_RE = re.compile(r"\bwith\s+([^\s;]+)", re.IGNORECASE)
_RECV_ID_RE = re.compile(r"\bid\s+([^\s;]+)", re.IGNORECASE)
_RECV_IP_RE = re.compile(r"[\[(]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,})[\])]", re.IGNORECASE)
_RECV_HELO_RE = re.compile(r"helo=([^\s;)\]]+)", re.IGNORECASE)
_AUTH_CHECKS = {
    "pass": AuthCheck.PASS,
    "fail": AuthCheck.FAIL,
    "softfail": AuthCheck.SOFTFAIL,
    "neutral": AuthCheck.NEUTRAL,
    "none": AuthCheck.NONE,
    "temperror": AuthCheck.TEMPERROR,
    "permerror": AuthCheck.PERMERROR,
    "hardfail": AuthCheck.FAIL,
}


def _decode(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def _addr_list(raw_values: Iterable[str]) -> list[str]:
    return [addr.strip().lower() for _, addr in getaddresses(list(raw_values)) if "@" in addr]


def _parse_authentication_results(values: list[str]) -> dict[str, AuthCheck]:
    found: dict[str, AuthCheck] = {}
    for value in values:
        for method, result in _AR_METHOD_RE.findall(value):
            method = method.lower()
            if method not in found:
                found[method] = _AUTH_CHECKS.get(result.lower(), AuthCheck.NOT_CHECKED)
    return found


def _parse_received(values: list[str]) -> list[ReceivedHop]:
    hops: list[ReceivedHop] = []
    for i, raw in enumerate(values):
        raw_clean = " ".join(raw.split())
        head, _, date_part = raw_clean.rpartition(";")
        timestamp: Optional[datetime] = None
        if date_part:
            try:
                timestamp = parsedate_to_datetime(date_part.strip())
            except (TypeError, ValueError, IndexError):
                timestamp = None
        search_space = head or raw_clean
        from_m = _RECV_FROM_RE.search(search_space)
        by_m = _RECV_BY_RE.search(search_space)
        with_m = _RECV_WITH_RE.search(search_space)
        id_m = _RECV_ID_RE.search(search_space)
        ip_m = _RECV_IP_RE.search(search_space)
        helo_m = _RECV_HELO_RE.search(search_space)
        hops.append(
            ReceivedHop(
                index=i,
                raw=raw_clean,
                from_host=from_m.group(1).strip("[]()") if from_m else None,
                from_ip=ip_m.group(1) if ip_m else None,
                by_host=by_m.group(1).strip("[]()") if by_m else None,
                with_protocol=with_m.group(1) if with_m else None,
                hop_id=id_m.group(1) if id_m else None,
                helo=helo_m.group(1) if helo_m else None,
                timestamp=timestamp,
            )
        )
    for i in range(len(hops) - 1):
        t_new, t_old = hops[i].timestamp, hops[i + 1].timestamp
        if t_new and t_old:
            if t_new.tzinfo is None:
                t_new = t_new.replace(tzinfo=timezone.utc)
            if t_old.tzinfo is None:
                t_old = t_old.replace(tzinfo=timezone.utc)
            try:
                hops[i].delay_seconds = (t_new - t_old).total_seconds()
            except (TypeError, OverflowError):
                hops[i].delay_seconds = None
    return hops


class _LinkExtractor(HTMLParser):

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href_stack: list[str] = []
        self._text_stack: list[list[str]] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        adict = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "head"):
            self._hidden_depth += 1
        if tag == "a":
            self._href_stack.append(adict.get("href", ""))
            self._text_stack.append([])
        for attr in ("src", "background", "action"):
            val = adict.get(attr, "")
            if val.lower().startswith(("http://", "https://", "ftp://")):
                self.links.append((val, ""))

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "head") and self._hidden_depth > 0:
            self._hidden_depth -= 1
        if tag == "a" and self._href_stack:
            href = self._href_stack.pop()
            text = " ".join("".join(self._text_stack.pop()).split())
            if href:
                self.links.append((href, text))

    def handle_data(self, data: str) -> None:
        if self._hidden_depth:
            return
        if self._text_stack:
            self._text_stack[-1].append(data)


def _extract_html(html: str) -> list[tuple[str, str]]:
    parser = _LinkExtractor()
    parser.feed(html)
    parser.close()
    return parser.links


def _url_parts(href: str) -> tuple[Optional[str], Optional[str]]:
    href = href.strip()
    if href.lower().startswith(("mailto:", "tel:", "data:")):
        return href.split(":", 1)[0].lower(), None
    m = re.match(r"(?i)^([a-z][a-z0-9+.\-]*)://([^/\\?#]+)", href)
    if m:
        scheme = m.group(1).lower()
        hostport = m.group(2).rsplit("@", 1)[-1]
        if hostport.startswith("["):
            host = hostport[: hostport.find("]") + 1]
        else:
            host = hostport.rsplit(":", 1)[0] if ":" in hostport else hostport
        return scheme, (host.lower() or None)
    if href.lower().startswith("www."):
        return None, href.split("/", 1)[0].lower()
    return None, None


def _decode_part_text(part: EmailMessage) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    for enc in (charset, "utf-8", "latin-1"):
        try:
            return payload.decode(enc, errors="strict")
        except (LookupError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", errors="replace")


def _collect_urls(text_body: str, html_body: str) -> list[UrlItem]:
    items: list[UrlItem] = []
    seen: set[tuple[str, str, str]] = set()

    def add(href: str, display: str, source: str) -> None:
        href = href.strip()
        if not href:
            return
        scheme, host = _url_parts(href)
        key = (href, display, source)
        if key in seen:
            return
        seen.add(key)
        items.append(UrlItem(href=href, display_text=display or None, source=source,
                             scheme=scheme, host=host))

    if html_body:
        for href, text in _extract_html(html_body):
            add(href, text, "html")
    for m in _URL_RE.finditer(text_body):
        add(m.group(1).rstrip(".,;:!?"), "", "text")
    return items


def parse_bytes(raw: bytes, source_path: Optional[str] = None) -> EmailArtifact:
    warnings: list[str] = []
    msg: EmailMessage = email.message_from_bytes(raw, policy=email.policy.default)  # type: ignore[assignment]

    headers: dict[str, list[str]] = {}
    for key, value in msg.items():
        decoded = _decode(value)
        if _CONTROL_RE.search(decoded):
            warnings.append(f"control characters in header {key!r} (possible header injection)")
            decoded = _CONTROL_RE.sub("", decoded)
        headers.setdefault(key, []).append(decoded)

    from_pairs = getaddresses([_decode(v) for v in msg.get_all("From", [])])
    from_name, from_addr = (from_pairs[0] if from_pairs else ("", ""))
    from_name = _decode(from_name)

    auth_values = [_decode(v) for v in msg.get_all("Authentication-Results", [])]
    received_spf = [_decode(v) for v in msg.get_all("Received-SPF", [])]
    arc_values = [
        f"{k}: {_decode(v)}"
        for k, v in msg.items()
        if k.lower().startswith("arc-")
    ]
    declared = _parse_authentication_results(auth_values)

    auth = AuthResults(
        declared_spf=declared.get("spf", AuthCheck.NOT_CHECKED),
        declared_dkim=declared.get("dkim", AuthCheck.NOT_CHECKED),
        declared_dmarc=declared.get("dmarc", AuthCheck.NOT_CHECKED),
        authentication_results_raw=auth_values,
        arc_raw=arc_values,
        received_spf_raw=received_spf,
    )

    received = _parse_received([_decode(v) for v in msg.get_all("Received", [])])

    date_raw = msg.get("Date")
    date_val: Optional[datetime] = None
    if date_raw:
        try:
            date_val = parsedate_to_datetime(date_raw)
        except (TypeError, ValueError, IndexError):
            warnings.append("unparseable Date header")

    body_text, body_html = _walk_bodies(msg)
    attachments, inline_images = _walk_attachments(msg)
    urls = _collect_urls(body_text or "", body_html or "")

    artifact_id = hashlib.sha256(raw).hexdigest()[:16]

    return EmailArtifact(
        artifact_id=artifact_id,
        source_path=source_path,
        source_format="eml",
        from_addr=from_addr.lower() or None,
        from_name=from_name or None,
        to=_addr_list(msg.get_all("To", [])),
        cc=_addr_list(msg.get_all("Cc", [])),
        reply_to=_addr_list(msg.get_all("Reply-To", [])),
        return_path=(parseaddr(msg.get("Return-Path", ""))[1] or None),
        sender=(parseaddr(_decode(msg.get("Sender", "")))[1] or None),
        subject=_decode(msg.get("Subject")) or None,
        date=date_val,
        date_raw=date_raw,
        message_id=(msg.get("Message-ID") or "").strip() or None,
        received_chain=received,
        auth_results=auth,
        headers=headers,
        body_text=body_text or None,
        body_html=body_html or None,
        urls=urls,
        attachments=attachments,
        inline_images=inline_images,
        raw_size=len(raw),
        parse_warnings=warnings,
    )


def _walk_bodies(msg: EmailMessage) -> tuple[str, str]:
    text_parts: list[str] = []
    html_parts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        if disp == "attachment":
            continue
        if ctype == "text/plain":
            text_parts.append(_decode_part_text(part))  # type: ignore[arg-type]
        elif ctype == "text/html":
            html_parts.append(_decode_part_text(part))  # type: ignore[arg-type]
    return "\n".join(t for t in text_parts if t), "\n".join(h for h in html_parts if h)


def _walk_attachments(msg: EmailMessage) -> tuple[list[Attachment], list[InlineImage]]:
    attachments: list[Attachment] = []
    inline_images: list[InlineImage] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        filename = _decode(filename) if filename else None
        cid = (part.get("Content-ID") or "").strip().strip("<>") or None

        is_body = ctype in ("text/plain", "text/html") and disp != "attachment" and not filename
        if is_body:
            continue

        payload = part.get_payload(decode=True)
        data = payload if isinstance(payload, (bytes, bytearray)) else None
        size = len(data) if data else 0
        sha256 = hashlib.sha256(data).hexdigest() if data else None

        if (disp == "inline" or (cid and ctype.startswith("image/"))) and disp != "attachment":
            inline_images.append(
                InlineImage(content_id=cid, filename=filename, content_type=ctype,
                            size=size, sha256=sha256)
            )
            continue

        attachments.append(
            Attachment(filename=filename, content_type=ctype, size=size, sha256=sha256,
                       content_disposition=disp or None, data=bytes(data) if data else None)
        )
    return attachments, inline_images


def parse_file(path: Union[str, Path]) -> EmailArtifact:
    path = Path(path)
    if path.suffix.lower() == ".msg":
        return _parse_msg(path)
    raw = path.read_bytes()
    return parse_bytes(raw, source_path=str(path))


def _parse_msg(path: Path) -> EmailArtifact:
    try:
        import extract_msg  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Reading .msg files needs the optional 'msg' extra: pip install 'scop3[msg]'"
        ) from exc

    m = extract_msg.Message(str(path))
    as_eml = getattr(m, "asEmlBytes", None)
    if callable(as_eml):
        try:
            artifact = parse_bytes(as_eml(), source_path=str(path))
            artifact.source_format = "msg"
            return artifact
        except Exception:  # noqa: BLE001
            pass

    raw = path.read_bytes()
    body_html = m.htmlBody.decode("utf-8", "replace") if isinstance(m.htmlBody, bytes) else (m.htmlBody or "")
    body_text = m.body or ""
    urls = _collect_urls(body_text, body_html or "")
    return EmailArtifact(
        artifact_id=hashlib.sha256(raw).hexdigest()[:16],
        source_path=str(path),
        source_format="msg",
        from_addr=(parseaddr(m.sender or "")[1] or None),
        from_name=(parseaddr(m.sender or "")[0] or None),
        to=_addr_list([m.to or ""]),
        cc=_addr_list([m.cc or ""]),
        subject=m.subject or None,
        date_raw=str(m.date) if m.date else None,
        message_id=(m.messageId or None),
        body_text=body_text or None,
        body_html=body_html or None,
        urls=urls,
        raw_size=len(raw),
        parse_warnings=["parsed via extract-msg field fallback"],
    )
