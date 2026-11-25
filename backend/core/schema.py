"""Shared pydantic base for every module schema (ported from scop3.core.models)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class Model(BaseModel):
    """Shared config: forbid silent typos, coerce enums to their string value.

    ``validate_default=True`` matters here: with ``use_enum_values`` alone, pydantic coerces
    *provided* enum values to strings but leaves enum *defaults* as enum objects, so a default
    like ``verified_spf`` would render as ``AuthCheck.NOT_CHECKED`` instead of ``not_checked``.
    Coercing defaults keeps every enum field a plain string end to end (safe: our enums subclass
    ``str``, so ``"fail" == AuthCheck.FAIL`` still holds for analyzer comparisons).
    """

    model_config = ConfigDict(use_enum_values=True, extra="forbid", validate_default=True)
