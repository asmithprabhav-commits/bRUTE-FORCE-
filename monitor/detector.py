import logging
from datetime import datetime, timedelta

import config
import database as db

log = logging.getLogger("detector")


def check_bruteforce(username, ip_address):
    """Failed login ke baad call hota h. Return: (attack_detected, failed_count_in_window)"""
    window_start = db.fmt(datetime.now() - timedelta(seconds=config.TIME_WINDOW))
    count = db.count_failed_since(ip_address, window_start)

    if count < config.THRESHOLD:
        return False, count

    # ek attack = ek alert. naya alert tabhi jab is IP ka pichla alert is window se pehle ka ho
    last = db.last_alert_time(ip_address)
    if last is None or last < window_start:
        db.create_alert(username, ip_address, count)
        log.warning("BRUTE FORCE detected ip=%s user=%s failed=%d window=%ds",
                    ip_address, username, count, config.TIME_WINDOW)

    # attacker ka IP kuch minute ke liye block
    db.block_ip(ip_address, config.BLOCK_MINUTES,
                f"{count} failed logins in {config.TIME_WINDOW}s")
    log.warning("IP blocked ip=%s minutes=%d", ip_address, config.BLOCK_MINUTES)

    return True, count
