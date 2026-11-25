"""Static attachment analyzer: judge a file by its *bytes*, never by running it.

Email attachments are the classic malware delivery vector, and the two biggest tells
are visible without ever opening — let alone detonating — the file:

1. **What the file really is vs. what it claims to be.** The MIME ``content_type`` and
   the filename extension are attacker-controlled labels. The first few *bytes* of a file
   (its "magic") are not so easily faked without breaking the format. ``invoice.pdf.exe``
   whose bytes begin with ``MZ`` is a Windows executable wearing a PDF costume; a part
   declared ``application/pdf`` whose bytes are ``PK\\x03\\x04`` is really a ZIP. We compare
   the declared story against the real magic and flag every divergence.

2. **Office macro autoexec triggers.** A ``.docm``/``.xlsm`` is just a ZIP (OOXML) that
   contains a ``word/vbaProject.bin`` (or ``xl/vbaProject.bin``) OLE stream holding VBA
   code. VBA has *auto-run* entry points — procedures named ``AutoOpen``, ``Document_Open``,
   ``AutoClose``, ``AutoExec`` — that Office executes **automatically the moment the document
   opens**, with no further user action. That is precisely what makes a "macro-enabled"
   document weaponisable: the payload fires on open. The procedure names are stored as
   plain ASCII inside ``vbaProject.bin``. That is why ``olevba`` — and our dependency-free
   fallback — can *see* an ``AutoOpen`` trigger by scanning bytes, **without compiling or
   executing a single line of VBA**. Pair an autoexec trigger with an execution primitive
   (``Shell``, ``WScript.Shell``, ``URLDownloadToFile``, ``powershell``) and you have the
   canonical macro-dropper.

Everything here is **read-only and offline**. We never open a handle that executes code,
never write extracted files to disk, and touch the network only for an opt-in VirusTotal
*hash* lookup (never an upload). Optional tools (``python-magic``, ``oletools``) sharpen
the analysis when installed but are never required — their absence degrades to a single
INFO note plus the built-in byte scans, and ``analyze()`` never raises.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Optional

from backend.detectors.analyzers.base import BaseAnalyzer
from backend.core.config import Config
from backend.intake.schema import Attachment, EmailArtifact
from backend.detectors.schema import Category, Finding, Severity

# --------------------------------------------------------------------------- #
# Own magic-byte signature table (offset 0 unless noted). Order matters: longer
# / more-specific signatures are checked before generic ones.
# --------------------------------------------------------------------------- #
_SIGNATURES: list[tuple[bytes, str]] = [
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),  # also OOXML (docx/xlsx/pptx/docm), jar, apk, odf
    (b"PK\x05\x06", "zip"),  # empty archive
    (b"PK\x07\x08", "zip"),  # spanned archive
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),  # legacy MS Office (.doc/.xls/.ppt), .msi
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),  # Windows PE/DOS executable (.exe/.dll/.scr)
]

# Filename extensions that execute code directly on a Windows/macOS host.
_EXECUTABLE_EXTS = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msp", "bat", "cmd", "vbs",
    "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1", "hta", "jar", "lnk",
    "reg", "sh", "app", "dll", "gadget", "msc", "vb",
}
_ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tar", "tgz", "cab", "iso", "img", "ace", "arj"}

# Extension -> the magic families we expect it to carry. Absence of an entry means
# "no strong expectation" (we won't cry mismatch for it).
_EXT_EXPECTED_MAGIC: dict[str, set[str]] = {
    "pdf": {"pdf"},
    "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"},
    "docm": {"zip"}, "xlsm": {"zip"}, "pptm": {"zip"},
    "doc": {"ole"}, "xls": {"ole"}, "ppt": {"ole"}, "msi": {"ole"},
    "zip": {"zip"}, "jar": {"zip"}, "apk": {"zip"},
    "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"}, "tgz": {"gzip"},
    "exe": {"pe"}, "dll": {"pe"}, "scr": {"pe"},
}

# ASCII markers scanned inside vbaProject.bin (dependency-free fallback for olevba).
_VBA_AUTOEXEC = [b"AutoOpen", b"AutoClose", b"AutoExec", b"Document_Open",
                 b"Workbook_Open", b"Document_Close", b"AutoNew"]
_VBA_SUSPICIOUS = [b"Shell", b"WScript.Shell", b"URLDownloadToFile", b"powershell",
                   b"CreateObject", b"cmd.exe", b"base64", b"VBA.CreateObject",
                   b"GetObject", b"MSXML2", b"ADODB.Stream"]

# PDF dangerous tokens scanned in raw bytes (fallback for pdfid).
_PDF_TOKENS = [b"/OpenAction", b"/AA", b"/JavaScript", b"/JS", b"/Launch",
               b"/EmbeddedFile", b"/RichMedia", b"/SubmitForm"]

_OOXML_MACRO_ENTRIES = {"word/vbaProject.bin", "xl/vbaProject.bin",
                        "ppt/vbaProject.bin", "vbaProject.bin"}


def _ext_chain(filename: Optional[str]) -> list[str]:
    """Lower-cased extension chain, e.g. ``invoice.pdf.exe`` -> ``['pdf', 'exe']``."""
    if not filename:
        return []
    base = filename.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    parts = base.split(".")
    return [p.lower() for p in parts[1:] if p]  # drop the stem


def _detect_magic(data: Optional[bytes]) -> Optional[str]:
    """Return our detected type family from the leading bytes, or None if unknown."""
    if not data:
        return None
    head = data[:16]
    for sig, name in _SIGNATURES:
        if head.startswith(sig):
            return name
    return None


def _python_magic_type(data: bytes) -> Optional[str]:
    """Richer libmagic description when python-magic is installed; else None."""
    try:
        import magic  # type: ignore
    except ImportError:
        return None
    try:
        return magic.from_buffer(data[:4096])  # type: ignore[no-any-return]
    except Exception:  # any libmagic hiccup must never break analysis
        return None


class AttachmentAnalyzer(BaseAnalyzer):
    """Static, offline analysis of email attachments (magic bytes, macros, PDFs, archives)."""

    name = "attachment_analyzer"
    category = Category.ATTACHMENT

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        findings: list[Finding] = []
        attachments = artifact.attachments or []

        if not attachments:
            findings.append(
                self.finding(
                    id="ATTACH_NONE",
                    severity=Severity.INFO,
                    title="No attachments to analyze",
                    description="The message carries no non-inline attachments.",
                    evidence={"attachment_count": 0},
                    tags=["attachment", "info"],
                    i18n_key="attach.none",
                )
            )
            return findings

        # One-shot note about which optional tools are absent (transparency for the reviewer).
        findings.append(self._capability_note())

        max_bytes = config.attachment.max_scan_bytes
        for att in attachments:
            findings.extend(self._analyze_one(att, config, max_bytes))
        return findings

    # ------------------------------------------------------------------ #
    # Per-attachment pipeline
    # ------------------------------------------------------------------ #
    def _analyze_one(self, att: Attachment, config: Config, max_bytes: int) -> list[Finding]:
        out: list[Finding] = []
        name = att.filename or "(unnamed)"
        exts = _ext_chain(att.filename)
        magic_type = _detect_magic(att.data)
        rich_type = _python_magic_type(att.data) if att.data else None

        base_evidence = {
            "filename": name,
            "declared_content_type": att.content_type,
            "declared_extension": exts[-1] if exts else None,
            "size": att.size,
            "sha256": att.sha256,
            "detected_type": magic_type,
        }
        if rich_type:
            base_evidence["libmagic_type"] = rich_type

        # Always emit an inventory INFO so every attachment is on the record.
        out.append(
            self.finding(
                id="ATTACH_INVENTORY",
                severity=Severity.INFO,
                title=f"Attachment inventoried: {name}",
                description=(
                    f"{name} — declared '{att.content_type}', "
                    f"detected magic '{magic_type or 'unknown'}', {att.size} bytes."
                ),
                evidence=base_evidence,
                tags=["attachment", "inventory"],
                i18n_key="attach.inventory",
                i18n_params={
                    "name": name,
                    "content_type": att.content_type,
                    "magic_type": magic_type or "unknown",
                    "size": att.size,
                },
            )
        )

        # Empty or oversized: record and skip heavy parsing.
        if att.size == 0 or not att.data:
            out.append(
                self.finding(
                    id="ATTACH_EMPTY_OR_TRUNCATED",
                    severity=Severity.LOW,
                    title=f"Empty or truncated attachment: {name}",
                    description="Attachment has zero bytes (truncated or stripped); cannot inspect content.",
                    evidence=base_evidence,
                    confidence=0.6,
                    recommendation="Obtain the original message; a stripped body may hide the real payload.",
                    tags=["attachment", "truncated"],
                    i18n_key="attach.empty_or_truncated",
                    i18n_params={"name": name},
                )
            )
            return out
        if att.size > max_bytes:
            out.append(
                self.finding(
                    id="ATTACH_OVERSIZED",
                    severity=Severity.INFO,
                    title=f"Attachment exceeds scan limit: {name}",
                    description=(
                        f"{att.size} bytes exceeds max_scan_bytes ({max_bytes}); "
                        "skipping deep content parsing."
                    ),
                    evidence={**base_evidence, "max_scan_bytes": max_bytes},
                    recommendation="Raise attachment.max_scan_bytes to inspect large files.",
                    tags=["attachment", "oversized"],
                    i18n_key="attach.oversized",
                    i18n_params={"name": name, "size": att.size, "max_bytes": max_bytes},
                )
            )
            return out

        # 1) Structural filename red flags (independent of bytes).
        out.extend(self._check_extensions(att, exts, base_evidence))
        # 2) Declared-vs-real type mismatch.
        out.extend(self._check_mismatch(att, exts, magic_type, base_evidence))
        # 3) Format-specific static scans.
        if magic_type == "zip":
            out.extend(self._scan_ooxml_or_zip(att, base_evidence))
        elif magic_type == "ole":
            out.extend(self._scan_ole(att, base_evidence))
        if magic_type == "pdf" or (exts and exts[-1] == "pdf"):
            out.extend(self._scan_pdf(att, base_evidence))
        # 4) Optional VirusTotal hash lookup.
        out.extend(self._virustotal(att, config, base_evidence))
        return out

    # ------------------------------------------------------------------ #
    # Structural checks
    # ------------------------------------------------------------------ #
    def _check_extensions(self, att: Attachment, exts: list[str], base: dict) -> list[Finding]:
        out: list[Finding] = []
        name = att.filename or "(unnamed)"
        final = exts[-1] if exts else None

        # Double extension where an inner extension masquerades as a document but the
        # final one executes (invoice.pdf.exe, report.docx.js).
        if len(exts) >= 2 and final in _EXECUTABLE_EXTS:
            out.append(
                self.finding(
                    id="ATTACH_DOUBLE_EXTENSION",
                    severity=Severity.HIGH,
                    title=f"Deceptive double extension: {name}",
                    description=(
                        f"Filename ends in an executable extension '.{final}' behind a "
                        f"document-looking one ('.{exts[-2]}'). Classic disguise to trick "
                        "users who see only the first extension."
                    ),
                    evidence={**base, "extension_chain": exts},
                    confidence=0.95,
                    recommendation="Do not open. Treat as executable; block at the gateway.",
                    tags=["attachment", "double-extension", "masquerade"],
                    i18n_key="attach.double_extension",
                    i18n_params={"name": name, "final": final, "prev_ext": exts[-2]},
                )
            )
        elif final in _EXECUTABLE_EXTS:
            out.append(
                self.finding(
                    id="ATTACH_EXECUTABLE_EXTENSION",
                    severity=Severity.HIGH,
                    title=f"Executable attachment: {name}",
                    description=f"Attachment carries a directly-executable extension '.{final}'.",
                    evidence={**base, "extension_chain": exts},
                    confidence=0.85,
                    recommendation="Executables are almost never legitimate email attachments.",
                    tags=["attachment", "executable"],
                    i18n_key="attach.executable_extension",
                    i18n_params={"name": name, "final": final},
                )
            )
        return out

    def _check_mismatch(
        self, att: Attachment, exts: list[str], magic_type: Optional[str], base: dict
    ) -> list[Finding]:
        final = exts[-1] if exts else None
        if not magic_type or not final:
            return []
        expected = _EXT_EXPECTED_MAGIC.get(final)
        if not expected or magic_type in expected:
            return []
        # A PE hiding under a document/PDF extension is the worst case.
        severity = Severity.HIGH
        return [
            self.finding(
                id="ATTACH_TYPE_MISMATCH",
                severity=severity,
                title=f"Declared type does not match real bytes: {att.filename}",
                description=(
                    f"Extension '.{final}' implies {sorted(expected)}, but the leading bytes "
                    f"identify a '{magic_type}' file. The label is likely forged to bypass "
                    "filters or fool the recipient."
                ),
                evidence={**base, "expected_magic": sorted(expected), "actual_magic": magic_type},
                confidence=0.9,
                recommendation="Trust the magic bytes, not the extension. Quarantine.",
                tags=["attachment", "type-mismatch", "masquerade"],
                i18n_key="attach.type_mismatch",
                i18n_params={
                    "filename": att.filename,
                    "final": final,
                    "expected": sorted(expected),
                    "magic_type": magic_type,
                },
            )
        ]

    # ------------------------------------------------------------------ #
    # OOXML / ZIP
    # ------------------------------------------------------------------ #
    def _scan_ooxml_or_zip(self, att: Attachment, base: dict) -> list[Finding]:
        out: list[Finding] = []
        name = att.filename or "(unnamed)"
        try:
            zf = zipfile.ZipFile(io.BytesIO(att.data or b""))
            names = zf.namelist()
        except (zipfile.BadZipFile, OSError) as exc:
            out.append(
                self.finding(
                    id="ATTACH_ZIP_UNREADABLE",
                    severity=Severity.LOW,
                    title=f"Unreadable ZIP container: {name}",
                    description=f"Bytes start like a ZIP but the archive could not be listed: {exc}.",
                    evidence={**base, "error": str(exc)},
                    confidence=0.5,
                    tags=["attachment", "archive"],
                    i18n_key="attach.zip_unreadable",
                    i18n_params={"name": name, "error": str(exc)},
                )
            )
            return out

        macro_entries = [n for n in names if n in _OOXML_MACRO_ENTRIES or n.endswith("vbaProject.bin")]
        if macro_entries:
            out.extend(self._scan_macros(zf, macro_entries, base, name))
        else:
            # Plain archive: inspect entries for masquerading / nesting.
            out.extend(self._scan_archive_entries(zf, names, base, name))
        return out

    def _scan_macros(
        self, zf: zipfile.ZipFile, macro_entries: list[str], base: dict, name: str
    ) -> list[Finding]:
        """Detect VBA macros and, statically, their autoexec + execution primitives."""
        out: list[Finding] = []

        # Try oletools/olevba first for a rich, structured extraction.
        rich = self._olevba(zf, base)
        if rich is not None:
            return rich

        # Dependency-free fallback: scan the raw vbaProject.bin bytes for ASCII markers.
        blob = b""
        for entry in macro_entries:
            try:
                blob += zf.read(entry)
            except (KeyError, zipfile.BadZipFile, OSError):
                continue
        low = blob.lower()
        autoexec = [m.decode() for m in _VBA_AUTOEXEC if m.lower() in low]
        suspicious = [m.decode() for m in _VBA_SUSPICIOUS if m.lower() in low]

        ev = {**base, "macro_entries": macro_entries,
              "autoexec_triggers": autoexec, "suspicious_keywords": suspicious,
              "analysis": "static byte scan (oletools not installed)"}

        if autoexec and suspicious:
            out.append(
                self.finding(
                    id="ATTACH_MACRO_AUTOEXEC",
                    severity=Severity.HIGH,
                    title=f"Auto-executing macro with execution primitive: {name}",
                    description=(
                        f"vbaProject.bin contains autoexec trigger(s) {autoexec} together with "
                        f"execution keyword(s) {suspicious}. An autoexec procedure (e.g. AutoOpen / "
                        "Document_Open) runs the moment the document opens, and the paired keyword "
                        "gives it a way to launch code — the classic macro-dropper pattern. Detected "
                        "by scanning bytes; nothing was executed."
                    ),
                    evidence=ev,
                    confidence=0.9,
                    recommendation="Do not enable content. Detonate only in an isolated sandbox.",
                    tags=["attachment", "macro", "autoexec", "vba"],
                    i18n_key="attach.macro_autoexec_with_primitive",
                    i18n_params={"name": name, "autoexec": autoexec, "suspicious": suspicious},
                )
            )
        elif autoexec:
            out.append(
                self.finding(
                    id="ATTACH_MACRO_AUTOEXEC",
                    severity=Severity.HIGH,
                    title=f"Auto-executing macro trigger: {name}",
                    description=(
                        f"vbaProject.bin contains autoexec trigger(s) {autoexec} that run automatically "
                        "on document open. Detected via static byte scan; nothing was executed."
                    ),
                    evidence=ev,
                    confidence=0.8,
                    recommendation="Treat macro-enabled documents from email as hostile by default.",
                    tags=["attachment", "macro", "autoexec", "vba"],
                    i18n_key="attach.macro_autoexec",
                    i18n_params={"name": name, "autoexec": autoexec},
                )
            )
        else:
            out.append(
                self.finding(
                    id="ATTACH_MACRO_PRESENT",
                    severity=Severity.MEDIUM,
                    title=f"Office macro present: {name}",
                    description=(
                        "The OOXML document embeds a VBA project (vbaProject.bin). No autoexec "
                        "trigger was seen in a static scan, but macros are a common payload host."
                    ),
                    evidence=ev,
                    confidence=0.75,
                    recommendation="Verify the sender; do not enable macros unless certain.",
                    tags=["attachment", "macro", "vba"],
                    i18n_key="attach.macro_present",
                    i18n_params={"name": name},
                )
            )
        return out

    def _olevba(self, zf: zipfile.ZipFile, base: dict) -> Optional[list[Finding]]:
        """Structured macro analysis via oletools when installed; None if unavailable."""
        try:
            from oletools.olevba import VBA_Parser  # type: ignore
        except ImportError:
            return None
        try:
            raw = zf.fp.read() if zf.fp else None  # type: ignore[union-attr]
        except Exception:
            raw = None
        if raw is None:
            return None
        try:
            vba = VBA_Parser(filename="attachment", data=raw)
            if not vba.detect_vba_macros():
                return []
            triggers: list[str] = []
            keywords: list[str] = []
            for _f, _s, kw_type, kw in vba.analyze_macros():  # type: ignore[misc]
                label = str(kw)
                if str(kw_type).lower().startswith("autoexec"):
                    triggers.append(label)
                elif str(kw_type).lower().startswith("suspicious"):
                    keywords.append(label)
            vba.close()
        except Exception:
            return None  # any olevba failure falls back to the byte scan
        ev = {**base, "autoexec_triggers": triggers, "suspicious_keywords": keywords,
              "analysis": "oletools/olevba static extraction"}
        sev = Severity.CRITICAL if (triggers and keywords) else (
            Severity.HIGH if triggers else Severity.MEDIUM)
        return [
            self.finding(
                id="ATTACH_MACRO_AUTOEXEC" if triggers else "ATTACH_MACRO_PRESENT",
                severity=sev,
                title=f"VBA macro analyzed statically (olevba): {base.get('filename')}",
                description=(
                    f"olevba extracted autoexec triggers {triggers or 'none'} and suspicious "
                    f"keywords {keywords or 'none'} without executing the code."
                ),
                evidence=ev,
                confidence=0.9,
                recommendation="Do not enable content. Sandbox-detonate to confirm behavior.",
                tags=["attachment", "macro", "vba", "olevba"],
                i18n_key="attach.macro_olevba",
                i18n_params={
                    "filename": base.get("filename"),
                    "triggers": triggers or "none",
                    "keywords": keywords or "none",
                },
            )
        ]

    def _scan_archive_entries(
        self, zf: zipfile.ZipFile, names: list[str], base: dict, name: str
    ) -> list[Finding]:
        out: list[Finding] = []
        encrypted = any((info.flag_bits & 0x1) for info in zf.infolist())
        if encrypted:
            out.append(
                self.finding(
                    id="ATTACH_ARCHIVE_ENCRYPTED",
                    severity=Severity.MEDIUM,
                    title=f"Password-protected archive: {name}",
                    description=(
                        "Archive is encrypted, so its contents cannot be inspected statically. "
                        "Password-protected archives are frequently used to smuggle malware past "
                        "scanners (the password is supplied in the email body)."
                    ),
                    evidence={**base, "entry_count": len(names)},
                    confidence=0.7,
                    recommendation="Cannot inspect. Treat with suspicion; the password in-body is a tell.",
                    tags=["attachment", "archive", "encrypted"],
                    i18n_key="attach.archive_encrypted",
                    i18n_params={"name": name},
                )
            )
        nested = [n for n in names if n.rsplit(".", 1)[-1].lower() in _ARCHIVE_EXTS]
        bad_entries = []
        for n in names:
            entry_exts = _ext_chain(n.rsplit("/", 1)[-1])
            final = entry_exts[-1] if entry_exts else None
            if final in _EXECUTABLE_EXTS or (len(entry_exts) >= 2 and final in _EXECUTABLE_EXTS):
                bad_entries.append(n)
        if bad_entries:
            out.append(
                self.finding(
                    id="ATTACH_ARCHIVE_EXECUTABLE_ENTRY",
                    severity=Severity.HIGH,
                    title=f"Archive contains executable/masquerading entries: {name}",
                    description=(
                        f"Zip entries with executable or double extensions: {bad_entries[:10]}. "
                        "Archiving an executable is a common way to bypass attachment filters."
                    ),
                    evidence={**base, "executable_entries": bad_entries[:20], "entry_count": len(names)},
                    confidence=0.85,
                    recommendation="Block. Do not extract or run.",
                    tags=["attachment", "archive", "executable"],
                    i18n_key="attach.archive_executable_entry",
                    i18n_params={"name": name, "bad_entries": bad_entries[:10]},
                )
            )
        if nested:
            out.append(
                self.finding(
                    id="ATTACH_ARCHIVE_NESTED",
                    severity=Severity.LOW,
                    title=f"Nested archive inside {name}",
                    description=(
                        f"Archive contains further archive(s): {nested[:10]}. Nesting is used to "
                        "frustrate scanners and hide payloads."
                    ),
                    evidence={**base, "nested_archives": nested[:20]},
                    confidence=0.6,
                    tags=["attachment", "archive", "nested"],
                    i18n_key="attach.archive_nested",
                    i18n_params={"name": name, "nested": nested[:10]},
                )
            )
        return out

    # ------------------------------------------------------------------ #
    # Legacy OLE
    # ------------------------------------------------------------------ #
    def _scan_ole(self, att: Attachment, base: dict) -> list[Finding]:
        """Legacy .doc/.xls (OLE compound file): note possible VBA storage + byte scan."""
        data = att.data or b""
        low = data.lower()
        has_vba = b"vba" in low or b"macros" in low or b"_vba_project" in low
        autoexec = [m.decode() for m in _VBA_AUTOEXEC if m.lower() in low]
        suspicious = [m.decode() for m in _VBA_SUSPICIOUS if m.lower() in low]
        ev = {**base, "vba_storage_suspected": has_vba,
              "autoexec_triggers": autoexec, "suspicious_keywords": suspicious,
              "analysis": "static byte scan of OLE compound file"}
        if autoexec:
            sev, fid = Severity.HIGH, "ATTACH_MACRO_AUTOEXEC"
            desc = (f"Legacy OLE document with autoexec trigger(s) {autoexec} in its byte stream — "
                    "runs automatically on open. Detected statically.")
            i18n_key = "attach.ole_macro_autoexec"
            i18n_params = {"autoexec": autoexec}
        elif has_vba:
            sev, fid = Severity.MEDIUM, "ATTACH_MACRO_PRESENT"
            desc = ("Legacy OLE document appears to contain VBA macro storage (Office 97-2003 format), "
                    "a classic macro-malware carrier.")
            i18n_key = "attach.ole_macro_present"
            i18n_params = {}
        else:
            return []
        i18n_params["filename"] = att.filename
        return [
            self.finding(
                id=fid,
                severity=sev,
                title=f"Legacy Office macro indicators: {att.filename}",
                description=desc,
                evidence=ev,
                confidence=0.7,
                recommendation="Do not enable macros. Verify the sender out-of-band.",
                tags=["attachment", "macro", "ole", "legacy"],
                i18n_key=i18n_key,
                i18n_params=i18n_params,
            )
        ]

    # ------------------------------------------------------------------ #
    # PDF
    # ------------------------------------------------------------------ #
    def _scan_pdf(self, att: Attachment, base: dict) -> list[Finding]:
        data = att.data or b""
        found = [t.decode() for t in _PDF_TOKENS if t in data]
        if not found:
            return []
        active = {"/OpenAction", "/AA", "/Launch", "/JavaScript", "/JS"}
        high = bool(active.intersection(found))
        return [
            self.finding(
                id="ATTACH_PDF_ACTIVE_CONTENT",
                severity=Severity.HIGH if high else Severity.MEDIUM,
                title=f"PDF with active/embedded content: {att.filename}",
                description=(
                    f"Static byte scan found dangerous PDF token(s) {found}. /OpenAction and /AA "
                    "auto-run on open; /JavaScript, /JS and /Launch execute code or programs; "
                    "/EmbeddedFile can carry a payload. No PDF was rendered."
                ),
                evidence={**base, "pdf_tokens": found,
                          "analysis": "raw byte scan (pdfid not required)"},
                confidence=0.75 if high else 0.6,
                recommendation="Open only in a sandboxed viewer with JavaScript disabled.",
                tags=["attachment", "pdf", "active-content"],
                i18n_key="attach.pdf_active_content",
                i18n_params={"filename": att.filename, "found": found},
            )
        ]

    # ------------------------------------------------------------------ #
    # VirusTotal (opt-in, hash-only, guarded network)
    # ------------------------------------------------------------------ #
    def _virustotal(self, att: Attachment, config: Config, base: dict) -> list[Finding]:
        if not config.attachment.enable_virustotal:
            return []
        key = config.virustotal_key()
        if not key:
            return [
                self.finding(
                    id="ATTACH_VT_SKIPPED",
                    severity=Severity.INFO,
                    title="VirusTotal lookup skipped (no API key)",
                    description=(
                        "attachment.enable_virustotal is on but no API key is set in the "
                        f"'{config.secrets.virustotal_key_env}' environment variable."
                    ),
                    evidence={"sha256": att.sha256},
                    tags=["attachment", "virustotal", "skipped"],
                    i18n_key="attach.vt_skipped",
                    i18n_params={"key_env": config.secrets.virustotal_key_env},
                )
            ]
        if not att.sha256:
            return []
        try:
            import requests  # installed, but guard defensively

            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{att.sha256}",
                headers={"x-apikey": key},
                timeout=10,
            )
        except Exception as exc:  # network errors must never break analysis
            return [
                self.finding(
                    id="ATTACH_VT_ERROR",
                    severity=Severity.INFO,
                    title="VirusTotal lookup failed",
                    description=f"Hash lookup errored: {exc}.",
                    evidence={"sha256": att.sha256, "error": str(exc)},
                    tags=["attachment", "virustotal", "error"],
                    i18n_key="attach.vt_error",
                    i18n_params={"error": str(exc)},
                )
            ]
        if resp.status_code == 404:
            return [
                self.finding(
                    id="ATTACH_VT_UNKNOWN",
                    severity=Severity.INFO,
                    title="Hash unknown to VirusTotal",
                    description="No prior submission of this file hash was found.",
                    evidence={"sha256": att.sha256},
                    tags=["attachment", "virustotal"],
                    i18n_key="attach.vt_unknown",
                )
            ]
        try:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = int(stats.get("malicious", 0))
        except Exception:
            return []
        if malicious > 0:
            return [
                self.finding(
                    id="ATTACH_VT_MALICIOUS",
                    severity=Severity.CRITICAL if malicious >= 5 else Severity.HIGH,
                    title=f"VirusTotal: {malicious} engines flag this file",
                    description=f"{malicious} AV engines classify this hash as malicious.",
                    evidence={**base, "vt_malicious": malicious, "vt_stats": stats},
                    confidence=0.95,
                    recommendation="Confirmed-bad hash. Block and hunt for other recipients.",
                    tags=["attachment", "virustotal", "malicious"],
                    i18n_key="attach.vt_malicious",
                    i18n_params={"malicious": malicious},
                )
            ]
        return [
            self.finding(
                id="ATTACH_VT_CLEAN",
                severity=Severity.INFO,
                title="VirusTotal: no engines flag this file",
                description="Hash is known to VirusTotal and currently flagged by 0 engines.",
                evidence={"sha256": att.sha256, "vt_malicious": 0},
                tags=["attachment", "virustotal"],
                i18n_key="attach.vt_clean",
            )
        ]

    # ------------------------------------------------------------------ #
    # Capability transparency
    # ------------------------------------------------------------------ #
    def _capability_note(self) -> Finding:
        missing = []
        for mod, tool in (("magic", "python-magic"), ("oletools", "oletools")):
            try:
                __import__(mod)
            except ImportError:
                missing.append(tool)
        if not missing:
            return self.finding(
                id="ATTACH_CAPABILITIES",
                severity=Severity.INFO,
                title="Attachment analysis running with full toolset",
                description="python-magic and oletools are installed; using enhanced static analysis.",
                evidence={"optional_tools": "all present"},
                tags=["attachment", "capability"],
                i18n_key="attach.capabilities",
            )
        return self.finding(
            id="ATTACH_DEGRADED",
            severity=Severity.INFO,
            title="Attachment analysis degraded (optional tools missing)",
            description=(
                f"Running static byte-scan fallbacks; not installed: {', '.join(missing)}. "
                "Install for richer type detection and structured VBA extraction "
                "(pip install python-magic oletools)."
            ),
            evidence={"missing_tools": missing},
            tags=["attachment", "capability", "degraded"],
            i18n_key="attach.degraded",
            i18n_params={"missing": ", ".join(missing)},
        )
