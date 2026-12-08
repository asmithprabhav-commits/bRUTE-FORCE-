"""Alert notifications over a webhook (Slack, Discord, ntfy or any endpoint accepting JSON POST).

Disabled unless BFD_WEBHOOK_URL is set. Sending never blocks or breaks the login flow:
it runs in a background thread and failures are only logged.
"""

import json
import logging
import threading
import urllib.error
import urllib.request
from urllib.parse import urlparse

import config

log = logging.getLogger("notifier")


def build_payload(alert):
    text = (f"Brute-force attack detected: {alert['attempts']} failed logins from {alert['ip_address']} "
            f"(user '{alert['username']}') within {config.TIME_WINDOW}s. Source: {alert.get('source', 'web')}.")
    # "text" is read by Slack/Mattermost, "content" by Discord; "alert" carries the raw data.
    return {"text": text, "content": text, "alert": alert}


def send(alert, url=None, wait=False):
    """Send one alert. Returns the thread (or None if notifications are disabled)."""
    url = url if url is not None else config.WEBHOOK_URL
    if not url:
        return None
    if urlparse(url).scheme not in ("http", "https"):
        log.error("Webhook URL must start with http:// or https://; notification skipped",
                  extra={"event": "notify_skipped"})
        return None
    t = threading.Thread(target=_post, args=(url, build_payload(alert)), daemon=True)
    t.start()
    if wait:
        t.join()
    return t


def _post(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "bruteforce-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=config.WEBHOOK_TIMEOUT) as res:
            log.info("Alert notification sent (HTTP %s)", res.status, extra={"event": "notify_sent"})
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # Never log the URL itself: webhook URLs usually contain a secret token.
        log.error("Alert notification failed: %s", type(exc).__name__, extra={"event": "notify_failed"})
