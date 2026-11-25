"""LLM-as-judge: ask a language model whether a text reads as machine-written.

WHY this exists — and why it is only ever *one vote* in an ensemble
-------------------------------------------------------------------
A capable LLM is a surprisingly good stylistic critic: it has seen enough
human and synthetic prose to notice the tells the statistical detector also
keys on (uniform cadence, hedge-free politeness, zero typos). Used well, it
adds a semantic dimension the pure statistics miss — it can also read the
*intent* of the message, flagging phishing framing ("action required",
"verify your account") independently of authorship.

But an LLM judge is the least trustworthy signal we have, for three reasons:

* **It is non-deterministic and promptable.** Its verdict shifts with wording,
  temperature, and model version; an attacker who guesses the prompt can steer it.
* **It is unfalsifiable in isolation.** It returns a number with a story, and the
  story is always plausible. There is no ground truth to check it against inline.
* **It requires egress or a local daemon** we may not have. It must degrade to
  *nothing* without breaking the pipeline.

So the analyzer weights the judge *modestly* and only when it is actually
reachable. This module's contract is deliberately small and defensive:

    Judge().available(config) -> bool          # is a backend reachable at all?
    Judge().judge(text, config) -> dict | None # {p_ai, phishing_intent, reasoning}

Every network call and every optional import is guarded; on any failure the
methods return ``False`` / ``None`` and the ensemble simply proceeds without
this vote. We never raise into ``analyze()``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from backend.core.config import Config
from backend.core.logging import get_logger

log = get_logger("llm.judge")

# Kept short: we only need a verdict, and long inputs cost latency/tokens and
# leak more of a (possibly sensitive) email to a third party than necessary.
_MAX_CHARS = 4000

_SYSTEM_PROMPT = (
    "You are a forensic text analyst. You are given the body of an email. "
    "Judge two things independently:\n"
    "1) p_ai: the probability the text was written by a large language model "
    "rather than a human, from 0.0 (clearly human) to 1.0 (clearly machine).\n"
    "2) phishing_intent: the probability the text is trying to manipulate the "
    "reader into an urgent action (clicking, paying, logging in, opening an "
    "attachment), from 0.0 to 1.0.\n"
    "Be calibrated and skeptical: polished prose is weak evidence of AI, and "
    "short texts are hard to judge. Respond with ONLY a JSON object of the form "
    '{"p_ai": <float>, "phishing_intent": <float>, "reasoning": "<one sentence>"}.'
)


class Judge:
    """Thin, backend-agnostic client for an LLM stylistic/intent verdict."""

    # -- capability probe ----------------------------------------------------
    def available(self, config: Config) -> bool:
        """True if a backend *looks* usable. Cheap checks only — no network I/O.

        For OpenAI we require an API key in the configured env var. For Ollama we
        only require ``requests`` to be importable and a base_url configured; the
        actual daemon reachability is discovered (and handled) at ``judge`` time.
        """
        backend = (config.llm_judge.backend or "").lower()
        if backend == "openai":
            return bool(config.openai_key())
        if backend == "ollama":
            try:
                import requests  # noqa: F401
            except ImportError:
                return False
            return bool(config.llm_judge.base_url)
        return False

    # -- verdict -------------------------------------------------------------
    def judge(self, text: str, config: Config) -> Optional[dict[str, Any]]:
        """Return ``{p_ai, phishing_intent, reasoning}`` or ``None`` on any failure."""
        if not text or not text.strip():
            return None
        snippet = text.strip()[:_MAX_CHARS]
        backend = (config.llm_judge.backend or "").lower()
        try:
            if backend == "openai":
                raw = self._ask_openai(snippet, config)
            elif backend == "ollama":
                raw = self._ask_ollama(snippet, config)
            else:
                return None
        except Exception as exc:  # noqa: BLE001 — never let the judge break analysis
            log.debug("LLM judge unavailable/failed: %s", exc)
            return None
        return self._coerce(raw)

    # -- backends ------------------------------------------------------------
    def _ask_ollama(self, text: str, config: Config) -> Optional[str]:
        import requests  # guarded by available(); import here keeps it optional

        url = config.llm_judge.base_url.rstrip("/") + "/api/generate"
        prompt = f"{_SYSTEM_PROMPT}\n\n---EMAIL BODY---\n{text}\n---END---"
        payload = {
            "model": config.llm_judge.model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": config.llm_judge.temperature},
        }
        resp = requests.post(url, json=payload, timeout=config.llm_judge.timeout)
        resp.raise_for_status()
        return resp.json().get("response")

    def _ask_openai(self, text: str, config: Config) -> Optional[str]:
        import requests

        key = config.openai_key()
        if not key:
            return None
        url = "https://api.openai.com/v1/chat/completions"
        payload = {
            "model": config.llm_judge.model,
            "temperature": config.llm_judge.temperature,
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": text},
            ],
            "response_format": {"type": "json_object"},
        }
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        resp = requests.post(url, json=payload, headers=headers, timeout=config.llm_judge.timeout)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]

    # -- parsing -------------------------------------------------------------
    @staticmethod
    def _coerce(raw: Optional[str]) -> Optional[dict[str, Any]]:
        """Parse a model's JSON reply defensively; clamp probabilities to [0,1]."""
        if not raw:
            return None
        obj: Optional[dict[str, Any]] = None
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            # Some models wrap JSON in prose/markdown — grab the first {...} block.
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if m:
                try:
                    obj = json.loads(m.group(0))
                except (ValueError, TypeError):
                    obj = None
        if not isinstance(obj, dict):
            return None

        def clamp(v: Any) -> Optional[float]:
            try:
                return max(0.0, min(1.0, float(v)))
            except (TypeError, ValueError):
                return None

        p_ai = clamp(obj.get("p_ai"))
        if p_ai is None:  # a judge reply without a usable p_ai is worthless
            return None
        return {
            "p_ai": p_ai,
            "phishing_intent": clamp(obj.get("phishing_intent")),
            "reasoning": str(obj.get("reasoning", ""))[:500] or None,
        }
