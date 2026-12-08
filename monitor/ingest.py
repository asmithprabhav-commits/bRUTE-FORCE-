"""Live log ingestion: watch an authentication log and run the same brute-force detection on it.

Supported formats
  app   2026-09-07 22:01:10 user=alice ip=192.168.1.10 status=FAILED
  ssh   OpenSSH lines from /var/log/auth.log or /var/log/secure, e.g.
        Dec  8 10:01:02 host sshd[812]: Failed password for invalid user bob from 203.0.113.7 port 51022 ssh2
        2026-12-08T10:01:02.123456+05:30 host sshd[812]: Accepted publickey for alice from 198.51.100.4 port 22 ssh2

Usage
  python ingest.py --file /var/log/auth.log --format ssh --follow      # live, like `tail -f`
  python ingest.py --file sample_logs/app.log --format app            # replay a file once

Only monitor systems you own or are authorized to monitor.
"""

import argparse
import ipaddress
import logging
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime

import database as db
from detector import check_bruteforce
from logging_setup import setup_logging

log = logging.getLogger("ingest")


@dataclass
class Event:
    at: datetime
    username: str
    ip: str
    status: str  # SUCCESS or FAILED


APP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) user=(\S+) ip=(\S+) status=(SUCCESS|FAILED)\b")
SSH_TS = r"(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)"
SSH_FAILED_RE = re.compile(SSH_TS + r" \S+ sshd\[\d+\]: Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
SSH_OK_RE = re.compile(SSH_TS + r" \S+ sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+")


def _valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _ssh_time(ts, now=None):
    now = now or datetime.now()
    if ts[0].isdigit():  # ISO 8601 (rsyslog high-precision format)
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None, microsecond=0)
    # classic syslog has no year: assume this year, or last year if that would be in the future
    at = datetime.strptime(f"{now.year} {ts}", "%Y %b %d %H:%M:%S")
    return at.replace(year=now.year - 1) if at > now else at


def parse_line(line, fmt, now=None):
    """Return an Event for an authentication line, or None for anything else."""
    line = line.strip()
    if fmt == "app":
        m = APP_RE.match(line)
        if not m or not _valid_ip(m.group(3)):
            return None
        return Event(datetime.strptime(m.group(1), db.TIME_FORMAT), m.group(2)[:64], m.group(3), m.group(4))
    if fmt == "ssh":
        for regex, status in ((SSH_FAILED_RE, "FAILED"), (SSH_OK_RE, "SUCCESS")):
            m = regex.search(line)
            if m and _valid_ip(m.group("ip")):
                return Event(_ssh_time(m.group("ts"), now), m.group("user")[:64], m.group("ip"), status)
        return None
    raise ValueError(f"unknown format {fmt!r}")


def handle(event, source, block=False):
    """Store one event and run detection. Returns True if it raised a new alert."""
    db.record_login(event.username, event.ip, event.status, at=event.at, source=source)
    if event.status != "FAILED":
        return False
    detected, _ = check_bruteforce(event.username, event.ip, at=event.at, block=block, source=source)
    return detected


def read_once(path, fmt, source, block=False):
    stats = {"lines": 0, "events": 0, "alerts_before": len(db.get_alerts(limit=100000))}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            stats["lines"] += 1
            ev = parse_line(line, fmt)
            if ev:
                stats["events"] += 1
                handle(ev, source, block)
    stats["new_alerts"] = len(db.get_alerts(limit=100000)) - stats.pop("alerts_before")
    return stats


def follow(path, fmt, source, block=False, from_start=False, poll=0.5, stop=None):
    """tail -f with rotation handling. `stop` is an optional callable used by tests."""
    f, inode = None, None
    while stop is None or not stop():
        if f is None:
            try:
                f = open(path, encoding="utf-8", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
                if not from_start:
                    f.seek(0, os.SEEK_END)
                from_start = True  # after a rotation, always read the new file from the top
                log.info("Watching %s (%s format)", path, fmt, extra={"event": "watch_start", "source": source})
            except FileNotFoundError:
                time.sleep(poll)
                continue
        line = f.readline()
        if line:
            ev = parse_line(line, fmt)
            if ev:
                handle(ev, source, block)
            continue
        # no new data: check for rotation (file replaced or truncated)
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < f.tell():
                log.info("Log rotated, reopening %s", path, extra={"event": "log_rotated"})
                f.close()
                f = None
                continue
        except FileNotFoundError:
            pass
        time.sleep(poll)
    if f:
        f.close()


def main(argv=None):
    p = argparse.ArgumentParser(description="Ingest an authentication log and detect brute-force attacks.")
    p.add_argument("--file", required=True, help="log file to read")
    p.add_argument("--format", choices=("app", "ssh"), default="app")
    p.add_argument("--follow", action="store_true", help="keep watching for new lines (like tail -f)")
    p.add_argument("--from-start", action="store_true", help="with --follow: read existing lines first")
    p.add_argument("--block", action="store_true", help="also add attacking IPs to the web app's block list")
    args = p.parse_args(argv)
    setup_logging()
    db.initialize_database()
    source = args.format
    if args.follow:
        try:
            follow(args.file, args.format, source, args.block, args.from_start)
        except KeyboardInterrupt:
            return 0
    else:
        if not os.path.exists(args.file):
            print(f"error: {args.file} not found", file=sys.stderr)
            return 2
        s = read_once(args.file, args.format, source, args.block)
        print(f"read {s['lines']} lines, {s['events']} login events, {s['new_alerts']} new alert(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
