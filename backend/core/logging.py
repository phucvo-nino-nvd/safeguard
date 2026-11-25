"""Structured, dependency-free logging.

Emits one JSON object per line (easy to grep / ship to a SIEM) or a compact human line,
selected by the ``SCOP3_LOG_FORMAT`` env var (``json`` | ``text``, default ``text``).
Never logs secrets: callers pass metadata, not API keys.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

_CONFIGURED = False


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str | int | None = None) -> None:
    """Idempotently configure the root ``scop3`` logger."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    level = level or os.environ.get("SCOP3_LOG_LEVEL", "INFO")
    fmt = os.environ.get("SCOP3_LOG_FORMAT", "text").lower()

    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(_JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s  %(levelname)-7s  %(name)s  %(message)s", "%H:%M:%S")
        )

    root = logging.getLogger("scop3")
    root.setLevel(level)
    root.handlers.clear()
    root.addHandler(handler)
    root.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Get a child logger under the ``scop3`` namespace, configuring on first use."""
    if not _CONFIGURED:
        configure_logging()
    return logging.getLogger(f"scop3.{name}" if not name.startswith("scop3") else name)
