"""JSON logging with correlation IDs (PROJECT_SPEC Section 22.1). Do not use `print`."""

from __future__ import annotations

import json
import logging
import os
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

_context: ContextVar[dict[str, Any] | None] = ContextVar("log_context", default=None)


def bind(**kwargs: Any) -> None:
    """Fields added to every log line for the rest of this task (event_id, decision_id...)."""
    _context.set({**(_context.get() or {}), **{k: str(v) for k, v in kwargs.items()}})


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "service": os.getenv("SERVICE_NAME", record.name),
            "instance": os.getenv("ENGINE_INSTANCE_ID", ""),
            "msg": record.getMessage(),
            **(_context.get() or {}),
            **getattr(record, "extra_fields", {}),
        }
        return json.dumps(payload, ensure_ascii=False)


def setup(service: str) -> logging.Logger:
    os.environ.setdefault("SERVICE_NAME", service)
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(os.getenv("LOG_LEVEL", "INFO"))
    return logging.getLogger(service)
