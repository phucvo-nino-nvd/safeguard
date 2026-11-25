"""Runtime settings overlay for the assistant.

``config.yaml`` is read‑only (no write path), so the UI settings panel persists changes to a
small JSON overlay (``data/scop3_settings.json``) that is applied on top of the loaded
:class:`~backend.core.config.Config` at runtime. Only a whitelist of assistant fields is editable;
**secrets are never stored here and cannot be set from the UI** (the openai backend still reads
its key from the environment via ``Config.openai_key()``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.core.config import ROOT, AssistantConfig, Config, load_config
from backend.core.logging import get_logger

log = get_logger("settings")
_REPO_ROOT = ROOT  # backend/core (data/ lives there)

# UI-editable assistant fields. Storage paths and anything secret are deliberately excluded.
EDITABLE_KEYS: frozenset[str] = frozenset({
    "enable_assistant", "backend", "model", "vision_model", "base_url", "temperature", "timeout",
    "num_ctx", "max_iterations", "memory_enabled", "stream", "allow_network", "allow_web_search",
    "allow_web_fetch", "allow_vision", "allowed_tools", "searxng_url", "web_search_provider",
    "max_search_results", "max_upload_bytes",
})

# UI-editable top-level (non-assistant) fields, stored flat in the same overlay JSON.
EDITABLE_TOP_LEVEL: frozenset[str] = frozenset({"language"})
_VALID_LANGS = ("vi", "en")


def _settings_file(config: Config) -> Path:
    p = Path(config.assistant.settings_path)
    return p if p.is_absolute() else _REPO_ROOT / p


def load_overrides(config: Config) -> dict[str, Any]:
    """Read the persisted overlay (editable keys only). ``{}`` on missing/corrupt file."""
    path = _settings_file(config)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 — a corrupt overlay must never break startup
        log.warning("ignoring corrupt settings overlay %s: %s", path, exc)
        return {}
    allowed = EDITABLE_KEYS | EDITABLE_TOP_LEVEL
    return {k: v for k, v in data.items() if k in allowed} if isinstance(data, dict) else {}


def apply_overrides(config: Config) -> Config:
    """Return a NEW Config with the overlay merged (into ``.assistant`` and top-level ``language``)."""
    overrides = load_overrides(config)
    if not overrides:
        return config
    updated = config.model_copy(deep=True)
    asst_over = {k: v for k, v in overrides.items() if k in EDITABLE_KEYS}
    if asst_over:
        merged = {**config.assistant.model_dump(), **asst_over}
        try:
            updated.assistant = AssistantConfig.model_validate(merged)
        except Exception as exc:  # noqa: BLE001 — bad overlay -> fall back to base config
            log.warning("settings overlay invalid, using base config: %s", exc)
            return config
    if overrides.get("language") in _VALID_LANGS:
        updated.language = overrides["language"]
    return updated


def effective_assistant(config: Config) -> dict[str, Any]:
    """UI-editable subset of the (already-overlaid) assistant config. Contains no secrets."""
    data = config.assistant.model_dump()
    return {k: data[k] for k in EDITABLE_KEYS if k in data}


def effective_language(config: Config) -> str:
    return config.language if config.language in _VALID_LANGS else "vi"


def save_overrides(config: Config, patch: dict[str, Any]) -> dict[str, Any]:
    """Validate + persist an editable-subset patch onto ``config`` (the BASE config).

    Unknown/secret keys are dropped. Raises on a wrong-typed value (the API maps that to 422).
    Returns the new effective editable dict.
    """
    patch = patch or {}
    clean = {k: v for k, v in patch.items() if k in EDITABLE_KEYS}
    if patch.get("language") is not None:
        if patch["language"] not in _VALID_LANGS:
            raise ValueError(f"invalid language: {patch['language']!r}")
        clean["language"] = patch["language"]
    if not clean:
        raise ValueError("no editable settings in patch")
    combined_overlay = {**load_overrides(config), **clean}
    asst_subset = {k: v for k, v in combined_overlay.items() if k in EDITABLE_KEYS}
    validated = AssistantConfig.model_validate({**config.assistant.model_dump(), **asst_subset})
    path = _settings_file(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(combined_overlay, indent=2), encoding="utf-8")
    out = {k: getattr(validated, k) for k in EDITABLE_KEYS}
    if "language" in clean:
        out["language"] = clean["language"]
    return out


# --------------------------------------------------------------------------- #
# Process-wide runtime config shared by every module router (was api/app.py globals).
# CONFIG is the read-only base (analysis routes); effective() overlays the UI settings
# (assistant routes). reload() re-applies the overlay after a PATCH /settings.
# --------------------------------------------------------------------------- #
CONFIG: Config = load_config()
_effective: Config = apply_overrides(CONFIG)


def effective() -> Config:
    return _effective


def reload() -> None:
    global _effective
    _effective = apply_overrides(CONFIG)
