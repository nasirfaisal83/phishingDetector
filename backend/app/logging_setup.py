"""One JSON object per line on stdout. On EC2, Docker's awslogs driver ships it to CloudWatch Logs.

Only allow-listed fields are emitted. Request bodies, email fields, filenames, URLs, headers,
keys, tokens, provider responses and connection strings never reach the log.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

ALLOWED_FIELDS = (
    "event", "request_id", "scan_id", "node_id", "release", "method", "route", "status", "duration_ms",
    "db_ms", "reputation_ms", "reputation_status", "history_saved", "error_code", "score", "verdict",
    "rules_version", "count", "limit", "schema_version", "detail", "auth_status",
)  # fmt: skip


class JsonFormatter(logging.Formatter):
    def __init__(self, node_id: str, release: str):
        super().__init__()
        self.node_id = node_id
        self.release = release

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "node_id": self.node_id,
            "release": self.release,
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            for key in ALLOWED_FIELDS:
                if key in fields and fields[key] is not None:
                    payload[key] = fields[key]
        else:
            # Third-party messages: keep the logger name and the unformatted message template only.
            # Arguments can hold hostnames, addresses or driver error text, so they are dropped.
            payload["event"] = "library_log"
            payload["detail"] = f"{record.name}: {str(record.msg)[:200]}"
        return json.dumps(payload, separators=(",", ":"), default=str)


_logger = logging.getLogger("phishing")


def configure_logging(node_id: str, release: str, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(node_id, release))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # Uvicorn's access log would duplicate our request_completed event and include client addresses.
    logging.getLogger("uvicorn.access").disabled = True
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers[:] = []
        logging.getLogger(name).propagate = True
    # The pool logs connection failures with conninfo-free messages; keep them at WARNING.
    logging.getLogger("psycopg.pool").setLevel(logging.WARNING)


def log_event(event: str, level: int = logging.INFO, **fields: object) -> None:
    _logger.log(level, event, extra={"fields": {"event": event, **fields}})
