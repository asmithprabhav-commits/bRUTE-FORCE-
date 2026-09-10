from datetime import datetime, timedelta

from database import (
    get_recent_failed_attempts,
    create_alert,
    alert_already_exists
)


# Detection settings
THRESHOLD = 5
TIME_WINDOW = 60


def check_bruteforce(username, ip_address):

    attempts = get_recent_failed_attempts(ip_address)

    now = datetime.now()

    recent_attempts = []

    for attempt in attempts:

        timestamp = datetime.strptime(
            attempt["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        difference = (
            now - timestamp
        ).total_seconds()

        if difference <= TIME_WINDOW:
            recent_attempts.append(attempt)

    count = len(recent_attempts)

    # Brute-force threshold reached
    if count >= THRESHOLD:

        # Don't create duplicate alerts
        # for the same IP.
        if not alert_already_exists(ip_address):

            create_alert(
                username,
                ip_address,
                count
            )

            return True, count

        return True, count

    return False, count