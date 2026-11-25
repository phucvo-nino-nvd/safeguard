"""AI-authorship detector — is this email body machine-written?

WHY this analyzer exists
------------------------
Phishing at scale is now LLM-drafted: the copy is fluent, error-free, and evenly
paced in a way human-written mail rarely is. Detecting *machine authorship* is
therefore a genuine supporting signal for phishing triage — but it is a
**probability, never proof**. Human-edited AI, machine translation, and boilerplate
templates all read "AI-like", and short texts are essentially unjudgeable. We treat
the output accordingly: a soft signal capped at MEDIUM severity that nudges, never
convicts.

Why the two core signals work
------------------------------
* **Burstiness (variance of sentence length).** Humans write in bursts — a long
  clause, then a terse one, a fragment, an aside. LLMs, optimising next-token
  likelihood, regress toward a comfortable middle length and produce a *smoother*
  series. So a LOW coefficient of variation in sentence length is AI-leaning; a
  HIGH one is human-leaning. This needs zero dependencies and is our workhorse.
* **Perplexity (optional, gpt2).** Text an LLM finds *unsurprising* (low, uniform
  per-token perplexity) is more likely to have been produced by an LLM. It is a
  strong, orthogonal signal — but it needs transformers+torch, so it is strictly
  optional and skipped with an INFO note when unavailable.
* **Stylometric "too clean" tells (no deps).** Zero typos, uniform paragraph
  lengths, high but not extreme vocabulary richness, and heavy hedge/politeness
  boilerplate ("we kindly ask", "at your earliest convenience") each add a little.

Why ENSEMBLE beats LLM-as-judge alone
-------------------------------------
An LLM judge (:mod:`detectors.judge`) is fluent but non-deterministic, promptable,
unfalsifiable in isolation, and often unavailable. The statistical signals are
deterministic, explainable, and always present. Blending them — with the judge
weighted *modestly* and only when reachable — gives a verdict that is reproducible
on the installed stack, cannot be flipped by prompt-injection alone, and still
benefits from the judge's semantic read when we have it. The whole point is that
**no single signal is trusted**; the weights are documented and transparent below.
"""

from __future__ import annotations

import re
import statistics
from typing import Any, Optional

from detectors.analyzers.base import BaseAnalyzer
from core.config import Config
from detectors.schema import AuthorshipResult, Category, Finding, Severity
from intake.schema import EmailArtifact, SourceType
from detectors.judge import Judge

# --------------------------------------------------------------------------- #
# Ensemble weights — DELIBERATELY TRANSPARENT.
# Each entry maps a signal to (weight, is-heavy/optional). Weights are relative;
# they are renormalised over whichever signals actually produced a value, so the
# ensemble stays calibrated regardless of which optional pieces are present.
# --------------------------------------------------------------------------- #
_WEIGHTS = {
    "burstiness": 0.40,   # workhorse: variance of sentence length (no deps)
    "stylometry": 0.30,   # "too clean" tells, richness, punctuation (no deps)
    "perplexity": 0.45,   # strong & orthogonal, but optional (transformers+torch)
    "judge": 0.25,        # semantic vote, weighted modestly & only when reachable
}

_LABEL_AI = 0.65
_LABEL_HUMAN = 0.35

# Politeness / hedging boilerplate that LLM assistant-style drafts over-use.
_BOILERPLATE = [
    "at your earliest convenience", "we kindly ask", "we appreciate your",
    "should you have any questions", "please do not hesitate", "rest assured",
    "we are reaching out", "valued customer", "we understand that",
    "thank you for your continued", "in order to ensure", "we are committed",
    "prompt cooperation", "further action", "our records indicate",
]

_SENTENCE_SPLIT = re.compile(r"[.!?]+(?:\s+|$)")
_WORD_RE = re.compile(r"[A-Za-z']+")
# Casual/human markers: contractions, informal punctuation, sentence fragments.
_CONTRACTION_RE = re.compile(r"\b\w+'(?:t|s|re|ve|ll|d|m)\b", re.IGNORECASE)


class AiAuthorshipAnalyzer(BaseAnalyzer):
    """Ensemble estimator of P(email body written by an LLM)."""

    name = "ai_authorship"
    category = Category.AI_AUTHORSHIP

    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        # Short informal chat / social snippets are not what the stylometry is calibrated on and
        # only add noise; a scammer typing by hand is not evidence of anything either way.
        if artifact.source_type in (SourceType.CHAT, SourceType.SOCIAL):
            return []
        text = (artifact.body_text or "").strip()
        if not text and artifact.body_html:
            # Fall back to a crude tag-strip so HTML-only mail is still analysable.
            text = re.sub(r"<[^>]+>", " ", artifact.body_html)
            text = re.sub(r"\s+", " ", text).strip()

        cfg = config.ai_authorship
        result = self._score(text, config)

        # Severity scales with how confidently we believe it's AI, but is capped at
        # MEDIUM: authorship is a soft supporting signal, never a standalone verdict.
        combined = result.p_ai * result.confidence
        if result.label == "ai" and combined >= 0.45:
            severity = Severity.MEDIUM
        elif result.p_ai >= _LABEL_HUMAN and result.label != "human" and combined >= 0.15:
            severity = Severity.LOW
        else:
            severity = Severity.INFO

        note = ""
        if not cfg.enable_perplexity:
            note += (" Perplexity signal skipped (set ai_authorship.enable_perplexity"
                     " and install transformers+torch to enable).")
        elif result.perplexity is None:
            note += " Perplexity requested but transformers/torch unavailable — skipped."
        if not cfg.enable_judge:
            note += " LLM-judge skipped (enable ai_authorship.enable_judge)."
        elif result.judge is None:
            note += " LLM-judge enabled but no backend reachable — skipped."

        title = {
            "ai": "Email body likely written by an LLM",
            "uncertain": "Email body authorship uncertain",
            "human": "Email body reads as human-written",
        }[result.label]

        # Conditional diagnostic tail: which optional signals actually ran. Captured
        # as an i18n_param so the translated description keeps the exact English tail.
        signals_clause = (
            (", perplexity" if result.perplexity is not None else "")
            + (", and LLM-judge" if result.judge is not None else "")
        )

        finding = self.finding(
            id="AI_AUTHORSHIP_LIKELY",
            severity=severity,
            title=title,
            description=(
                f"Estimated P(AI-written) = {result.p_ai:.2f} "
                f"(confidence {result.confidence:.2f}, label '{result.label}'). "
                "Ensemble of statistical stylometry"
                + signals_clause
                + "." + note
            ),
            confidence=result.confidence,
            evidence={"authorship": result.model_dump()},
            recommendation=(
                "Treat as a soft supporting signal only. Corroborate with header, "
                "URL, and attachment findings before acting; do not accuse authorship "
                "on this alone."
            ),
            tags=["ai", "stylometry", "authorship", result.label],
            i18n_key={
                "ai": "ai.likely_ai",
                "uncertain": "ai.likely_uncertain",
                "human": "ai.likely_human",
            }[result.label],
            i18n_params={
                "p_ai": result.p_ai,
                "confidence": result.confidence,
                "label": result.label,
                "signals_clause": signals_clause,
                "note": note,
            },
        )
        return [finding]

    # ----------------------------------------------------------------------- #
    # Ensemble
    # ----------------------------------------------------------------------- #
    def _score(self, text: str, config: Config) -> AuthorshipResult:
        cfg = config.ai_authorship
        limitations = (
            "Probabilistic and evadable. Short texts, machine translation, human-edited "
            "AI output, and boilerplate templates all reduce reliability. This is a "
            "signal, not evidence."
        )

        # Degenerate input: nothing to measure.
        if not text:
            return AuthorshipResult(
                p_ai=0.5, confidence=0.0, label="uncertain",
                stylometry={"chars": 0}, signals=[],
                limitations="No body text to analyse. " + limitations,
            )

        stylo = self._stylometry(text)
        signals: list[dict[str, Any]] = []

        # --- Signal 1: burstiness (sentence-length variance) ---------------
        burst_p, burstiness = self._burstiness_signal(stylo)
        if burst_p is not None:
            signals.append({"name": "burstiness", "p_ai": burst_p,
                            "weight": _WEIGHTS["burstiness"],
                            "detail": f"cv={burstiness:.3f} (low=AI-like)"})

        # --- Signal 2: aggregate stylometric "too clean" tells -------------
        stylo_p = self._stylometry_signal(stylo)
        signals.append({"name": "stylometry", "p_ai": stylo_p,
                        "weight": _WEIGHTS["stylometry"],
                        "detail": stylo.get("summary", "")})

        # --- Signal 3: perplexity (optional, guarded) ----------------------
        perplexity: Optional[float] = None
        if cfg.enable_perplexity:
            perplexity, perp_p = self._perplexity_signal(text, cfg.perplexity_model)
            if perp_p is not None:
                signals.append({"name": "perplexity", "p_ai": perp_p,
                                "weight": _WEIGHTS["perplexity"],
                                "detail": f"perplexity={perplexity:.1f} (low+smooth=AI-like)"})

        # --- Signal 4: LLM-as-judge (optional, guarded, modest weight) -----
        judge_out: Optional[dict[str, Any]] = None
        if cfg.enable_judge:
            judge = Judge()
            if judge.available(config):
                judge_out = judge.judge(text, config)
                if judge_out and judge_out.get("p_ai") is not None:
                    signals.append({"name": "judge", "p_ai": float(judge_out["p_ai"]),
                                    "weight": _WEIGHTS["judge"],
                                    "detail": judge_out.get("reasoning") or "LLM verdict"})

        # --- Weighted ensemble over whichever signals produced a value -----
        total_w = sum(s["weight"] for s in signals)
        if total_w > 0:
            p_ai = sum(s["p_ai"] * s["weight"] for s in signals) / total_w
        else:
            p_ai = 0.5

        # Short-text shrinkage: with little text the statistical signals are noisy
        # (a 3-sentence note can look "smooth" by chance), so we must NOT over-claim.
        # Pull the estimate toward the neutral 0.5 prior in proportion to how far
        # below min_chars we are — this keeps genuinely short, natural mail from
        # being confidently labelled 'ai'.
        n_sent = stylo["n_sentences"]
        char_frac = _clamp01(len(text) / max(1, cfg.min_chars))
        # Variance is only trustworthy with enough sentences; ~8 is our comfort point.
        sent_frac = _clamp01(n_sent / 8.0)
        reliability = min(char_frac, sent_frac)
        if reliability < 1.0:
            p_ai = 0.5 + (p_ai - 0.5) * reliability
        p_ai = max(0.0, min(1.0, p_ai))

        # --- Confidence ----------------------------------------------------
        # LOW when the text is short or only a single signal is available; the
        # more independent signals agree on a length of real text, the higher.
        n_signals = len(signals)
        confidence = 0.55
        if reliability < 1.0:
            confidence = min(confidence, 0.20 + 0.35 * reliability)
        if n_signals <= 1:
            confidence = min(confidence, 0.30)
        elif reliability >= 1.0:
            confidence = min(0.9, 0.35 + 0.15 * n_signals)
        if reliability >= 1.0 and n_signals >= 2:
            # Agreement bonus: tight spread of signal probabilities => more sure.
            spread = max(s["p_ai"] for s in signals) - min(s["p_ai"] for s in signals)
            confidence = min(0.9, confidence + (0.15 * (1 - spread)))
        confidence = round(max(0.0, min(1.0, confidence)), 3)

        if p_ai >= _LABEL_AI:
            label = "ai"
        elif p_ai <= _LABEL_HUMAN:
            label = "human"
        else:
            label = "uncertain"

        return AuthorshipResult(
            p_ai=round(p_ai, 4),
            confidence=confidence,
            label=label,
            perplexity=perplexity,
            burstiness=round(burstiness, 4) if burstiness is not None else None,
            stylometry=stylo,
            judge=judge_out,
            signals=signals,
            limitations=limitations,
        )

    # ----------------------------------------------------------------------- #
    # Statistical signals (no dependencies)
    # ----------------------------------------------------------------------- #
    @staticmethod
    def _stylometry(text: str) -> dict[str, Any]:
        """Compute deterministic stylometric features from the raw text."""
        sentences = [s.strip() for s in _SENTENCE_SPLIT.split(text) if s.strip()]
        words = _WORD_RE.findall(text.lower())
        n_words = len(words)
        sent_lengths = [len(_WORD_RE.findall(s)) for s in sentences] or [0]

        # Paragraphs: blank-line separated blocks.
        paragraphs = [p for p in re.split(r"\n\s*\n", text) if p.strip()]
        para_word_counts = [len(_WORD_RE.findall(p)) for p in paragraphs] or [n_words]

        ttr = (len(set(words)) / n_words) if n_words else 0.0
        mean_sent = statistics.fmean(sent_lengths) if sent_lengths else 0.0
        stdev_sent = statistics.pstdev(sent_lengths) if len(sent_lengths) > 1 else 0.0
        cv_sent = (stdev_sent / mean_sent) if mean_sent else 0.0

        para_cv = 0.0
        if len(para_word_counts) > 1:
            pm = statistics.fmean(para_word_counts)
            para_cv = (statistics.pstdev(para_word_counts) / pm) if pm else 0.0

        contractions = len(_CONTRACTION_RE.findall(text))
        exclamations = text.count("!")
        # A crude "obvious typo" proxy: repeated chars (aaa), doubled spaces, etc.
        rough_typos = len(re.findall(r"\b\w*(.)\1\1\w*\b", text)) + text.count("  ")

        return {
            "chars": len(text),
            "n_words": n_words,
            "n_sentences": len(sentences),
            "n_paragraphs": len(paragraphs),
            "type_token_ratio": round(ttr, 4),
            "mean_sentence_len": round(mean_sent, 3),
            "stdev_sentence_len": round(stdev_sent, 3),
            "sentence_len_cv": round(cv_sent, 4),
            "paragraph_len_cv": round(para_cv, 4),
            "contractions": contractions,
            "exclamations": exclamations,
            "rough_typos": rough_typos,
            "boilerplate_hits": sum(1 for p in _BOILERPLATE if p in text.lower()),
            "summary": (
                f"cv_sent={cv_sent:.2f}, ttr={ttr:.2f}, "
                f"para_cv={para_cv:.2f}, boilerplate={sum(1 for p in _BOILERPLATE if p in text.lower())}"
            ),
        }

    @staticmethod
    def _burstiness_signal(stylo: dict[str, Any]) -> tuple[Optional[float], Optional[float]]:
        """Map sentence-length coefficient of variation to a P(AI) in [0,1].

        Human prose is bursty (high CV); LLM prose is smooth (low CV). We map with a
        soft threshold around cv≈0.55: well below => AI-leaning, well above => human.
        """
        if stylo["n_sentences"] < 3:
            return None, None  # too few sentences to trust variance
        cv = stylo["sentence_len_cv"]
        # cv 0.25 -> ~0.85 (very smooth/AI); cv 0.85 -> ~0.20 (very bursty/human).
        p = 1.0 - _clamp01((cv - 0.25) / (0.85 - 0.25))
        return round(_clamp01(p), 4), cv

    @staticmethod
    def _stylometry_signal(stylo: dict[str, Any]) -> float:
        """Aggregate the softer 'too clean / assistant-voice' tells into P(AI)."""
        score = 0.5  # neutral prior

        # Uniform paragraph lengths (low CV) are an AI tell.
        if stylo["n_paragraphs"] >= 3:
            score += 0.12 if stylo["paragraph_len_cv"] < 0.25 else -0.05

        # Assistant-style boilerplate / hedging.
        bp = stylo["boilerplate_hits"]
        score += min(0.20, 0.06 * bp)

        # Human casual markers pull toward human.
        score -= min(0.15, 0.04 * stylo["contractions"])
        score -= min(0.08, 0.03 * stylo["exclamations"])

        # Zero rough typos over a decent length is faintly AI-like; typos are human.
        if stylo["n_words"] >= 60:
            score += 0.06 if stylo["rough_typos"] == 0 else -0.08

        # Vocabulary richness: LLM prose tends to a moderate, not extreme, TTR.
        ttr = stylo["type_token_ratio"]
        if stylo["n_words"] >= 60 and 0.45 <= ttr <= 0.72:
            score += 0.06

        return round(_clamp01(score), 4)

    # ----------------------------------------------------------------------- #
    # Perplexity signal (optional — transformers + torch)
    # ----------------------------------------------------------------------- #
    @staticmethod
    def _perplexity_signal(text: str, model_name: str) -> tuple[Optional[float], Optional[float]]:
        """Compute gpt2 perplexity if transformers+torch are present; else (None, None)."""
        try:
            import torch  # type: ignore
            from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore
        except ImportError:
            return None, None
        try:
            tok = AutoTokenizer.from_pretrained(model_name)
            model = AutoModelForCausalLM.from_pretrained(model_name)
            model.eval()
            enc = tok(text, return_tensors="pt", truncation=True, max_length=512)
            input_ids = enc["input_ids"]
            with torch.no_grad():
                out = model(input_ids, labels=input_ids)
            perplexity = float(torch.exp(out.loss))
            # Lower, smoother perplexity => more AI-like. Map with a soft threshold
            # around gpt2 perplexity ≈ 60 (human prose typically higher).
            p = 1.0 - _clamp01((perplexity - 20.0) / (90.0 - 20.0))
            return round(perplexity, 3), round(_clamp01(p), 4)
        except Exception:  # noqa: BLE001 — model/download failure must not raise
            return None, None


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))
