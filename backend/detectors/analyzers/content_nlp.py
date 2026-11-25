"""Body-content social-engineering analyzer.

Phishing rarely wins on a single word — it wins on a *stack* of pretext moves that,
together, manufacture pressure: a generic greeting to hide that the sender does not know
you, an authority costume ("Security Team", "IT Department"), a manufactured deadline
("within 24 hours"), a threat ("permanently suspended", "loss of access"), and the ask
itself — a credential/OTP request or a financial lure. Any one of these is weak signal;
the more *independent* cue families that fire in one short message, the higher the odds it
is coercive rather than transactional.

Weighting rationale (which cues weigh most and why):
  * CREDENTIAL / OTP requests weigh the most — a legitimate provider almost never asks you
    to reply with a password or one-time code, so this cue is both rare in benign mail and
    the literal objective of most phishing. It alone can reach HIGH.
  * AUTHORITY impersonation + URGENCY are the classic one-two of pretext; each is common
    enough alone (real security notices exist) that we require corroboration, but together
    they lift severity sharply.
  * FEAR / THREAT language ("permanent loss of access", "legal action") is high-signal but
    rarer, so it adds a strong bump when present.
  * FINANCIAL LURE (invoice/refund/prize/lottery) is the second-most-common objective; on
    its own it is only moderately suspicious (real invoices exist), so it needs company.
  * GENERIC GREETING ("Dear Customer") is weak alone — plenty of bulk mail is impersonal —
    but it is a strong *amplifier*: an impersonal greeting wrapped around branded urgency
    is a top phishing tell, so we escalate greeting + any coercion cue.
  * HIDDEN TEXT (white-on-white / display:none / font-size:0) in the HTML is a deliberate
    evasion move — text meant for filters, not humans — and is treated as its own finding.

Everything here is bilingual (English + Vietnamese); Vietnamese cues are written unaccented
and matched on ``fold_vi(text)`` so accent-stripped scam SMS still match. Detection is pure and read-only, needs no network, and runs on the
standard library alone. An optional embeddings model (sentence-transformers) can be plugged
in later for template-similarity scoring; when absent we simply skip it and say so.
"""

from __future__ import annotations

import re
from typing import Optional

from backend.detectors.analyzers.base import BaseAnalyzer
from backend.core.config import Config
from backend.core.textutils import fold_vi, match_phrases
from backend.detectors.schema import Category, Finding, Severity
from backend.intake.schema import EmailArtifact

# --------------------------------------------------------------------------- #
# Cue families. Each entry is a list of (compiled regex, human phrase) pairs so
# we can both detect a family AND surface the exact phrases that matched as
# evidence. Patterns are word-boundary-aware and case-insensitive, and cover
# English + Vietnamese (unaccented, matched on fold_vi). Kept curated (not exhaustive) — precision over recall, so
# benign transactional mail stays quiet.
# --------------------------------------------------------------------------- #


def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


# Manufactured time pressure.
_URGENCY = _rx(
    r"\bimmediately\b",
    r"\bwithin\s+24\s+hours\b",
    r"\bwithin\s+\d+\s+hours\b",
    r"\burgent(?:ly)?\b",
    r"\bact\s+now\b",
    r"\bas\s+soon\s+as\s+possible\b",
    r"\bexpires?\b",
    r"\bngay\s+lap\s+tuc\b",
    r"\bkhan\s+cap\b",
    r"\bcang\s+som\s+cang\s+tot\b",
    r"\btrong\s+(?:vong\s+)?\d+\s*(?:gio|h|tieng|phut)\b",
    r"\btruoc\s+\d{1,2}\s*(?:h|gio)\b",
    r"\bhet\s+han\b",
)

# Authority costume / impersonation of a trusted internal function.
_AUTHORITY = _rx(
    r"\bsecurity\s+team\b",
    r"\bIT\s+department\b",
    r"\bsupport\s+team\b(?=.*\b(verify|suspend|password|account)\b)",
    r"\byour\s+account\s+has\s+been\s+limited\b",
    r"\baccount\s+has\s+been\s+(?:limited|restricted|locked)\b",
    r"\bon\s+behalf\s+of\b",
    r"\b(?:bo\s+phan|phong|doi\s+ngu)\s+(?:bao\s+mat|an\s+ninh|ky\s+thuat|cskh)\b",
    r"\bcham\s+soc\s+khach\s+hang\b(?=.*\b(xac minh|khoa|mat khau|tai khoan)\b)",
    r"\btai\s+khoan\s+cua\s+(?:ban|quy\s+khach)\s+(?:da\s+)?bi\s+(?:khoa|han\s+che|tam\s+khoa)\b",
    r"\b(?:cong\s+an|co\s+quan\s+dieu\s+tra|vien\s+kiem\s+sat|toa\s+an)\b",
)

# Fear / threat: consequence framing.
_THREAT = _rx(
    r"\bpermanently\s+suspend(?:ed)?\b",
    r"\bpermanent\s+(?:loss|suspension)\b",
    r"\bloss\s+of\s+access\b",
    r"\bwill\s+be\s+(?:suspended|terminated|deleted|closed)\b",
    r"\blegal\s+action\b",
    r"\bfailure\s+to\s+(?:act|respond|comply)\b",
    r"\bsuspend(?:ed)?\b",
    r"\bkhoa\s+vinh\s+vien\b",
    r"\bbi\s+(?:khoa|dong\s+bang|tam\s+ngung|vo\s+hieu\s+hoa)\b",
    r"\bmat\s+quyen\s+truy\s+cap\b",
    r"\bxu\s+ly\s+theo\s+(?:quy\s+dinh\s+)?(?:phap\s+luat)\b",
    r"\btruy\s+cuu\s+trach\s+nhiem\s+hinh\s+su\b",
    r"\bkhoi\s+to\b",
    r"\bphat\s+nguoi\b",
)

# Financial lure: money as bait.
_FINANCIAL = _rx(
    r"\binvoice\b",
    r"\bpayment\b",
    r"\brefund\b",
    r"\bwire\s+transfer\b",
    r"\bprize\b",
    r"\blottery\b",
    r"\bgift\s+card\b",
    r"\bhoa\s+don\b",
    r"\bthanh\s+toan\b",
    r"\bhoan\s+tien\b",
    r"\bchuyen\s+khoan\b",
    r"\bgiai\s+thuong\b",
    r"\bxo\s+so\b",
    r"\bthe\s+qua\s+tang\b",
    r"\bdat\s+coc\b",
)

# Credential / OTP harvesting — the actual objective. Weighted heaviest.
_CREDENTIAL = _rx(
    r"\bverify\s+your\s+identity\b",
    r"\bconfirm\s+your\s+(?:password|identity|details|account|credentials)\b",
    r"\bverify\s+your\s+(?:account|details|password)\b",
    r"\bupdate\s+your\s+(?:password|payment|billing)\b",
    r"\bone[-\s]?time\s+(?:code|password)\b",
    r"\bOTP\b",
    r"\benter\s+your\s+(?:password|pin|code)\b",
    r"\bxac\s+minh\s+(?:danh\s+tinh|tai\s+khoan|thong\s+tin)\b",
    r"\bnhap\s+(?:mat\s+khau|ma\s+pin|ma\s+otp|ma\s+xac\s+thuc)\b",
    r"\b(?:cung\s+cap|doc)\s+(?:giup\s+\w+\s+|cho\s+\w+\s+)?(?:ma|mat\s+khau|otp)\b",
    r"\bma\s+(?:xac\s+thuc|xac\s+nhan|otp|bao\s+mat)\b",
    r"\bcap\s+nhat\s+(?:sinh\s+trac\s+hoc|thong\s+tin\s+tai\s+khoan)\b",
)

# Impersonal greeting: strong amplifier, weak alone.
_GENERIC_GREETING = _rx(
    r"\bdear\s+(?:valued\s+)?customer\b",
    r"\bdear\s+(?:valued\s+)?(?:member|user|client|account\s+holder)\b",
    r"\bdear\s+(?:sir|madam)\b",
    r"\bkinh\s+gui\s+quy\s+khach\b",
    r"\bchao\s+quy\s+khach\b",
    r"\b(?:quy\s+)?khach\s+hang\s+than\s+men\b",
)

# --------------------------------------------------------------------------- #
# Hidden-text (HTML evasion) heuristics.
# --------------------------------------------------------------------------- #
_HIDDEN_STYLE = _rx(
    r"display\s*:\s*none",
    r"visibility\s*:\s*hidden",
    r"opacity\s*:\s*0(?:\.0+)?\b",
    r"font-size\s*:\s*0(?:px|pt|em)?\b",
    r"color\s*:\s*#f{3,6}\b",              # white text (#fff / #ffffff)
    r"color\s*:\s*white\b",
    r"color\s*:\s*rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)",
    r'\bhidden\b(?=[^>]*>)',               # hidden attribute on a tag
)
_TAG_RE = re.compile(r"<[^>]+>")

# --------------------------------------------------------------------------- #
# Lightweight language detection via stopword frequency (en/vi). No heavy deps.
# --------------------------------------------------------------------------- #
_STOPWORDS = {
    "en": {
        "the", "and", "you", "your", "to", "of", "for", "in", "is", "are",
        "we", "has", "been", "will", "or", "on", "with", "that", "have", "this",
    },
    "vi": {  # unaccented: matched on fold_vi(text)
        "va", "cua", "la", "cho", "toi", "ban", "anh", "em", "co", "khong",
        "duoc", "nay", "da", "se", "mot", "cac", "nhung", "voi", "trong", "thi",
    },
}
_WORD_RE = re.compile(r"[a-z]+", re.IGNORECASE)


def _detect_language(text: str) -> str:
    """Return 'en', 'vi', or 'unknown' by comparing stopword hit rates."""
    words = [w.lower() for w in _WORD_RE.findall(fold_vi(text)[0])]
    if len(words) < 5:
        return "unknown"
    scores = {
        lang: sum(1 for w in words if w in sw) / len(words)
        for lang, sw in _STOPWORDS.items()
    }
    best = max(scores, key=scores.__getitem__)
    return best if scores[best] > 0.02 else "unknown"


def _strip_html(html: str) -> str:
    """Crude tag strip for cue matching when no plaintext body exists."""
    return " ".join(_TAG_RE.sub(" ", html).split())


def _match_family(text: str, patterns: list[re.Pattern[str]]) -> list[str]:
    """Distinct matched phrases for a cue family (accent-insensitive, order-preserving)."""
    return match_phrases(text, patterns)


class ContentNlpAnalyzer(BaseAnalyzer):
    """Score social-engineering / pretext signals in the message body.

    Emits a small, fixed set of family-level findings (never dozens of tiny ones):
    CONTENT_URGENCY, CONTENT_AUTHORITY_IMPERSONATION, CONTENT_THREAT,
    CONTENT_FINANCIAL_LURE, CONTENT_CREDENTIAL_REQUEST, CONTENT_GENERIC_GREETING,
    and CONTENT_HIDDEN_TEXT. Severity of each cue scales with how many *independent*
    cue families co-occur, so an isolated word stays LOW while a full pretext stack
    reaches HIGH.
    """

    name = "content_nlp"
    category = Category.CONTENT

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        findings: list[Finding] = []

        # Prefer plaintext; fall back to stripped HTML.
        text = artifact.body_text or ""
        if not text.strip() and artifact.body_html:
            text = _strip_html(artifact.body_html)
        if not text.strip():
            return findings  # nothing to say about an empty body

        lang = _detect_language(text)

        # --- run every cue family ------------------------------------------
        families: dict[str, list[str]] = {
            "urgency": _match_family(text, _URGENCY),
            "authority": _match_family(text, _AUTHORITY),
            "threat": _match_family(text, _THREAT),
            "financial": _match_family(text, _FINANCIAL),
            "credential": _match_family(text, _CREDENTIAL),
            "greeting": _match_family(text, _GENERIC_GREETING),
        }
        # How many *coercion* families fired (greeting is an amplifier, not coercion).
        coercion_fams = [k for k in ("urgency", "authority", "threat", "credential")
                         if families[k]]
        n_coercion = len(coercion_fams)
        has_financial = bool(families["financial"])
        has_greeting = bool(families["greeting"])
        # Total independent families (drives cross-cue escalation).
        n_indep = sum(1 for v in families.values() if v)

        base_evidence = {"language": lang}

        # --- CREDENTIAL / OTP request (heaviest weight) --------------------
        if families["credential"]:
            # Alone => MEDIUM; with any other coercion cue => HIGH.
            sev = Severity.HIGH if (n_coercion >= 2 or has_greeting) else Severity.MEDIUM
            findings.append(self.finding(
                id="CONTENT_CREDENTIAL_REQUEST",
                severity=sev,
                title="Message asks the recipient to hand over credentials / OTP",
                description=(
                    "The body requests a password, identity confirmation, or a one-time "
                    "code. Legitimate providers do not ask you to supply these in an email; "
                    "this is the defining objective of most credential-phishing."
                ),
                evidence={**base_evidence, "matched_phrases": families["credential"],
                          "co_occurring_cues": coercion_fams},
                confidence=0.9,
                recommendation="Do not enter credentials from an emailed link; navigate to "
                               "the provider directly and verify out of band.",
                tags=["social-engineering", "credential-harvest", f"lang:{lang}"],
                i18n_key="content.credential_request",
            ))

        # --- AUTHORITY impersonation ---------------------------------------
        if families["authority"]:
            sev = Severity.HIGH if n_coercion >= 3 else (
                Severity.MEDIUM if (n_coercion >= 2 or has_greeting) else Severity.LOW)
            findings.append(self.finding(
                id="CONTENT_AUTHORITY_IMPERSONATION",
                severity=sev,
                title="Body invokes a trusted authority to pressure the recipient",
                description=(
                    "The message poses as a security/IT function or asserts an account "
                    "restriction to borrow authority. Combined with urgency or a credential "
                    "ask, this is a classic pretext structure."
                ),
                evidence={**base_evidence, "matched_phrases": families["authority"],
                          "co_occurring_cues": coercion_fams},
                confidence=0.75,
                recommendation="Confirm any account restriction through the provider's real "
                               "site or app, not via the email.",
                tags=["social-engineering", "impersonation", f"lang:{lang}"],
                i18n_key="content.authority_impersonation",
            ))

        # --- URGENCY -------------------------------------------------------
        if families["urgency"]:
            sev = Severity.MEDIUM if (n_coercion >= 2 or has_greeting) else Severity.LOW
            findings.append(self.finding(
                id="CONTENT_URGENCY",
                severity=sev,
                title="Manufactured time pressure in the message body",
                description=(
                    "The body uses deadline/urgency language to rush the recipient past "
                    "normal scrutiny. Urgency alone is weak signal, but it corroborates "
                    "other pretext cues present in this message."
                ),
                evidence={**base_evidence, "matched_phrases": families["urgency"],
                          "co_occurring_cues": coercion_fams},
                confidence=0.6,
                recommendation="Treat artificial deadlines as a red flag; slow down and "
                               "verify independently.",
                tags=["social-engineering", "urgency", f"lang:{lang}"],
                i18n_key="content.urgency",
            ))

        # --- FEAR / THREAT -------------------------------------------------
        if families["threat"]:
            sev = Severity.MEDIUM if (n_coercion >= 2 or has_greeting) else Severity.LOW
            findings.append(self.finding(
                id="CONTENT_THREAT",
                severity=sev,
                title="Fear / consequence framing in the message body",
                description=(
                    "The body threatens account suspension, loss of access, or legal "
                    "action to coerce compliance — a hallmark of coercive phishing."
                ),
                evidence={**base_evidence, "matched_phrases": families["threat"],
                          "co_occurring_cues": coercion_fams},
                confidence=0.65,
                recommendation="Do not act on emailed threats; verify account status via "
                               "the provider directly.",
                tags=["social-engineering", "fear", f"lang:{lang}"],
                i18n_key="content.threat",
            ))

        # --- FINANCIAL lure ------------------------------------------------
        if has_financial:
            # Alone => LOW (real invoices exist); with coercion or generic greeting => MEDIUM.
            sev = Severity.MEDIUM if (n_coercion >= 1 or has_greeting) else Severity.LOW
            findings.append(self.finding(
                id="CONTENT_FINANCIAL_LURE",
                severity=sev,
                title="Financial bait in the message body",
                description=(
                    "The body dangles a payment, invoice, refund, prize, or transfer as "
                    "bait. Legitimate financial mail exists, so this is scored low on its "
                    "own and escalated when paired with pretext or an impersonal greeting."
                ),
                evidence={**base_evidence, "matched_phrases": families["financial"],
                          "co_occurring_cues": coercion_fams},
                confidence=0.55,
                recommendation="Verify any invoice/refund through your account with the "
                               "provider, not through emailed links.",
                tags=["social-engineering", "financial-lure", f"lang:{lang}"],
                i18n_key="content.financial_lure",
            ))

        # --- GENERIC greeting (amplifier) ----------------------------------
        if has_greeting:
            # Impersonal greeting wrapped in coercion/branding is a top tell.
            sev = Severity.MEDIUM if (n_coercion >= 1 or has_financial) else Severity.LOW
            findings.append(self.finding(
                id="CONTENT_GENERIC_GREETING",
                severity=sev,
                title="Impersonal greeting inconsistent with a real account relationship",
                description=(
                    "A generic greeting ('Dear Customer') hides that the sender does not "
                    "know the recipient. Weak alone, but a strong amplifier when the body "
                    "also carries urgency, threats, or a credential/financial ask."
                ),
                evidence={**base_evidence, "matched_phrases": families["greeting"],
                          "co_occurring_cues": coercion_fams,
                          "financial_cue": has_financial},
                confidence=0.5,
                recommendation="Be wary of urgent, impersonal mail claiming to be from a "
                               "provider you have an account with.",
                tags=["social-engineering", "generic-greeting", f"lang:{lang}"],
                i18n_key="content.generic_greeting",
            ))

        # --- HIDDEN TEXT (HTML evasion) ------------------------------------
        hidden = self._hidden_text_evidence(artifact.body_html)
        if hidden:
            findings.append(self.finding(
                id="CONTENT_HIDDEN_TEXT",
                severity=Severity.MEDIUM,
                title="Hidden text detected in the HTML body",
                description=(
                    "The HTML contains text styled to be invisible to humans "
                    "(white-on-white, display:none, opacity:0, or font-size:0). This is a "
                    "deliberate evasion technique — content aimed at filters, not readers."
                ),
                evidence={**base_evidence, "hidden_style_hits": hidden},
                confidence=0.7,
                recommendation="Inspect the raw HTML source; hidden content often carries "
                               "keyword-stuffing or filter-evasion payloads.",
                tags=["evasion", "hidden-text", f"lang:{lang}"],
                i18n_key="content.hidden_text",
            ))

        # --- Optional embeddings similarity (guarded, skipped gracefully) --
        emb_note = self._maybe_embeddings_note(text)
        if emb_note is not None:
            findings.append(emb_note)

        return findings

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _hidden_text_evidence(self, html: Optional[str]) -> list[str]:
        """Return the distinct hidden-styling patterns present in the HTML."""
        if not html:
            return []
        hits: list[str] = []
        for rx in _HIDDEN_STYLE:
            m = rx.search(html)
            if m:
                frag = " ".join(m.group(0).split())
                if frag.lower() not in {h.lower() for h in hits}:
                    hits.append(frag)
        return hits

    def _maybe_embeddings_note(self, text: str) -> Optional[Finding]:
        """Optional sentence-transformers template similarity; skip if absent.

        We never let a missing optional dependency raise: if the model is not
        installed we emit a single INFO finding explaining what was skipped and
        how to enable it, matching the analyzer contract's degrade-gracefully rule.
        """
        try:
            import sentence_transformers  # type: ignore  # noqa: F401
        except ImportError:
            return self.finding(
                id="CONTENT_EMBEDDINGS_SKIPPED",
                severity=Severity.INFO,
                title="Embeddings-based template similarity skipped",
                description=(
                    "Optional semantic similarity against known phishing templates was "
                    "not run because 'sentence-transformers' is not installed. Keyword and "
                    "structural cues were still evaluated."
                ),
                evidence={"missing_dependency": "sentence-transformers"},
                confidence=1.0,
                recommendation="Install the optional extra to enable it: "
                               "pip install 'scop3[embeddings]'.",
                tags=["degraded", "optional-dependency"],
                i18n_key="content.embeddings_skipped",
            )
        # Model present: we do not ship a template corpus here, so stay silent
        # rather than fabricate a score. (Hook point for a future corpus.)
        return None
