from __future__ import annotations

import email
import email.policy
import hashlib
import re
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable, Optional, Union

from common.schema import Attachment, EmailArtifact, UrlItem


_URL_RE = re.compile(
    r"""(?xi)\b(
        (?:https?://|ftp://|www\.)
        [^\s<>"'\)\]}]+
    )""",
)
_RECV_IP_RE = re.compile(r"[\[(]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,})[\])]", re.IGNORECASE)


def _decode(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def _addr_list(raw_values: Iterable[str]) -> list[str]:
    return [addr.strip().lower() for _, addr in getaddresses(list(raw_values)) if "@" in addr]


def _received_ips(values: list[str]) -> list[str]:
    ips: list[str] = []
    for raw in values:
        raw_clean = " ".join(raw.split())
        m = _RECV_IP_RE.search(raw_clean.rpartition(";")[0] or raw_clean)
        if m:
            ips.append(m.group(1))
    return ips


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


def parse_bytes(raw: bytes) -> EmailArtifact:
    msg: EmailMessage = email.message_from_bytes(raw, policy=email.policy.default)  # type: ignore[assignment]
    from_pairs = getaddresses([_decode(v) for v in msg.get_all("From", [])])
    from_addr = from_pairs[0][1] if from_pairs else ""
    body_text, body_html = _walk_bodies(msg)
    return EmailArtifact(
        artifact_id=hashlib.sha256(raw).hexdigest()[:16],
        source_format="eml",
        from_addr=from_addr.lower() or None,
        reply_to=_addr_list(msg.get_all("Reply-To", [])),
        return_path=(parseaddr(msg.get("Return-Path", ""))[1] or None),
        subject=_decode(msg.get("Subject")) or None,
        received_ips=_received_ips([_decode(v) for v in msg.get_all("Received", [])]),
        body_text=body_text or None,
        urls=_collect_urls(body_text or "", body_html or ""),
        attachments=_walk_attachments(msg),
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


def _walk_attachments(msg: EmailMessage) -> list[Attachment]:
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        filename = _decode(filename) if filename else None
        cid = (part.get("Content-ID") or "").strip().strip("<>") or None
        if ctype in ("text/plain", "text/html") and disp != "attachment" and not filename:
            continue
        if (disp == "inline" or (cid and ctype.startswith("image/"))) and disp != "attachment":
            continue
        payload = part.get_payload(decode=True)
        data = payload if isinstance(payload, (bytes, bytearray)) else None
        attachments.append(Attachment(filename=filename, sha256=hashlib.sha256(data).hexdigest() if data else None))
    return attachments


def parse_file(path: Union[str, Path]) -> EmailArtifact:
    path = Path(path)
    if path.suffix.lower() == ".msg":
        return _parse_msg(path)
    return parse_bytes(path.read_bytes())


def _parse_msg(path: Path) -> EmailArtifact:
    try:
        import extract_msg  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Reading .msg files needs the extract-msg package: pip install extract-msg"
        ) from exc

    m = extract_msg.Message(str(path))
    as_eml = getattr(m, "asEmlBytes", None)
    if callable(as_eml):
        try:
            artifact = parse_bytes(as_eml())
            artifact.source_format = "msg"
            return artifact
        except Exception:  # noqa: BLE001
            pass

    raw = path.read_bytes()
    body_html = m.htmlBody.decode("utf-8", "replace") if isinstance(m.htmlBody, bytes) else (m.htmlBody or "")
    body_text = m.body or ""
    return EmailArtifact(
        artifact_id=hashlib.sha256(raw).hexdigest()[:16],
        source_format="msg",
        from_addr=(parseaddr(m.sender or "")[1] or None),
        subject=m.subject or None,
        body_text=body_text or None,
        urls=_collect_urls(body_text, body_html or ""),
    )
