import logging
from datetime import datetime, timedelta

import config
import database as db
import notifier

log = logging.getLogger("detector")


def check_bruteforce(username, ip_address, at=None, block=True, source="web"):
    """Run after a failed login. Return: (attack_detected, failed_count_in_window)

    at     -- time of the failed attempt (ingested logs pass their own timestamp); default now
    block  -- add the IP to the web app's block list (log ingestion only does this with --block)
    """
    at = at or datetime.now()
    window_start = db.fmt(at - timedelta(seconds=config.TIME_WINDOW))
    count = db.count_failed_since(ip_address, window_start, until=db.fmt(at))

    if count < config.THRESHOLD:
        return False, count

    # ek attack = ek alert. naya alert tabhi jab is IP ka pichla alert is window se pehle ka ho
    last = db.last_alert_time(ip_address)
    if last is None or last < window_start:
        alert = db.create_alert(username, ip_address, count, at=at, source=source)
        log.warning("BRUTE FORCE detected ip=%s user=%s failed=%d window=%ds", ip_address, username, count,
                    config.TIME_WINDOW, extra={"event": "attack_detected", "ip": ip_address, "user": username,
                                               "failed": count, "window": config.TIME_WINDOW, "source": source,
                                               "alert_id": alert["id"]})
        notifier.send(alert)

    if block:
        # attacker ka IP kuch minute ke liye block
        db.block_ip(ip_address, config.BLOCK_MINUTES, f"{count} failed logins in {config.TIME_WINDOW}s")
        log.warning("IP blocked ip=%s minutes=%d", ip_address, config.BLOCK_MINUTES,
                    extra={"event": "ip_blocked", "ip": ip_address, "minutes": config.BLOCK_MINUTES})

    return True, count
