"""Logging for the monitor: human-readable text (default) or structured JSON lines.

JSON mode (BFD_LOG_FORMAT=json) writes one object per line, e.g.
{"ts": "2026-12-08T10:00:00", "level": "WARNING", "logger": "detector", "event": "attack_detected",
 "msg": "...", "ip": "203.0.113.7", "user": "admin", "failed": 5}
so the log can be shipped to a SIEM or searched with jq.
"""

import json
import logging
from datetime import datetime

import config

# Extra fields that log calls may attach with  log.info(..., extra={...})
FIELDS = ("event", "ip", "user", "failed", "window", "minutes", "source", "status", "alert_id")


class JsonFormatter(logging.Formatter):
    def format(self, record):
        out = {
            "ts": datetime.fromtimestamp(record.created).isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in FIELDS:
            if hasattr(record, key):
                out[key] = getattr(record, key)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False)


def setup_logging(log_file=None, fmt=None, level=None):
    """Configure the root logger once: console + log file, text or JSON."""
    fmt = (fmt or config.LOG_FORMAT).lower()
    formatter = JsonFormatter() if fmt == "json" else logging.Formatter(
        "%(asctime)s  %(levelname)-7s  %(name)s  %(message)s")
    handlers = [logging.StreamHandler(), logging.FileHandler(log_file or config.LOG_FILE, encoding="utf-8")]
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()
    for h in handlers:
        h.setFormatter(formatter)
        root.addHandler(h)
    root.setLevel(level or config.LOG_LEVEL)
