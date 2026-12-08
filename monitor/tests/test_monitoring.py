"""Tests for log ingestion, webhook notifications and structured logging.

Run from the monitor/ folder:  python -m unittest discover -s tests -v
"""
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

TMP = tempfile.mkdtemp()
os.environ.setdefault("BFD_DATABASE", os.path.join(TMP, "test.db"))
os.environ.setdefault("BFD_LOG_FILE", os.path.join(TMP, "test.log"))
os.environ.setdefault("BFD_THRESHOLD", "5")
os.environ.setdefault("BFD_WINDOW", "60")
os.environ.setdefault("BFD_ADMIN_PASSWORD", "test-only-admin-password")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
import database as db  # noqa: E402
import ingest  # noqa: E402
import notifier  # noqa: E402
from detector import check_bruteforce  # noqa: E402
from logging_setup import JsonFormatter  # noqa: E402

db.initialize_database()
NOW = datetime(2026, 12, 8, 12, 0, 0)


def clear_tables():
    for table in ("login_attempts", "alerts", "blocked_ips"):
        db.query(f"DELETE FROM {table}", commit=True)


def app_line(sec, ip="203.0.113.7", status="FAILED", user="alice"):
    return f"2026-12-08 11:{sec // 60:02d}:{sec % 60:02d} user={user} ip={ip} status={status}\n"


class ParserTests(unittest.TestCase):

    def test_app_format(self):
        ev = ingest.parse_line("2026-09-07 22:01:10 user=alice ip=192.168.1.10 status=FAILED", "app")
        self.assertEqual((ev.username, ev.ip, ev.status), ("alice", "192.168.1.10", "FAILED"))
        self.assertEqual(ev.at, datetime(2026, 9, 7, 22, 1, 10))

    def test_ssh_failed_invalid_user_classic_syslog(self):
        line = "Dec  8 10:01:02 web1 sshd[812]: Failed password for invalid user bob from 203.0.113.7 port 51022 ssh2"
        ev = ingest.parse_line(line, "ssh", now=NOW)
        self.assertEqual((ev.username, ev.ip, ev.status), ("bob", "203.0.113.7", "FAILED"))
        self.assertEqual(ev.at, datetime(2026, 12, 8, 10, 1, 2))

    def test_ssh_accepted_iso_timestamp_and_ipv6(self):
        line = "2026-12-08T10:01:02.123456+05:30 web1 sshd[812]: Accepted publickey for alice from 2001:db8::5 port 22 ssh2"
        ev = ingest.parse_line(line, "ssh", now=NOW)
        self.assertEqual((ev.username, ev.ip, ev.status), ("alice", "2001:db8::5", "SUCCESS"))
        self.assertEqual(ev.at, datetime(2026, 12, 8, 10, 1, 2))

    def test_syslog_without_year_never_in_future(self):
        ev = ingest.parse_line("Dec 31 23:59:00 h sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2",
                               "ssh", now=datetime(2027, 1, 1, 0, 5))
        self.assertEqual(ev.at.year, 2026)

    def test_irrelevant_and_malformed_lines_ignored(self):
        for line in ("", "random text", "Dec  8 10:01:02 h sshd[1]: Connection closed by 203.0.113.7 port 1",
                     "2026-09-07 22:01:10 user=a ip=999.1.1.1 status=FAILED"):
            self.assertIsNone(ingest.parse_line(line, "ssh" if "sshd" in line else "app"), line)


class IngestDetectionTests(unittest.TestCase):

    def setUp(self):
        clear_tables()
        self.log = os.path.join(TMP, f"auth_{self._testMethodName}.log")

    def write(self, lines):
        with open(self.log, "w", encoding="utf-8") as f:
            f.writelines(lines)

    def test_burst_within_window_raises_one_alert(self):
        self.write([app_line(s) for s in range(0, 50, 10)] + [app_line(55)])  # 6 failures in 55 s
        stats = ingest.read_once(self.log, "app", "app")
        self.assertEqual((stats["events"], stats["new_alerts"]), (6, 1))
        alert = db.get_alerts()[0]
        self.assertEqual((alert["ip_address"], alert["attempts"], alert["source"]), ("203.0.113.7", 5, "app"))
        self.assertEqual(alert["timestamp"], "2026-12-08 11:00:40")  # event time, not ingestion time

    def test_spread_out_failures_do_not_alert(self):
        self.write([app_line(s) for s in range(0, 600, 61)])  # 10 failures, never 5 within 60 s
        self.assertEqual(ingest.read_once(self.log, "app", "app")["new_alerts"], 0)

    def test_successes_and_other_ips_are_separate(self):
        lines = [app_line(s, ip="198.51.100.1") for s in range(4)] + [app_line(s, ip="198.51.100.2") for s in range(4)]
        lines += [app_line(10, ip="198.51.100.1", status="SUCCESS")]
        self.write(lines)
        self.assertEqual(ingest.read_once(self.log, "app", "app")["new_alerts"], 0)

    def test_ingestion_does_not_block_unless_asked(self):
        self.write([app_line(s) for s in range(5)])
        ingest.read_once(self.log, "app", "app")
        self.assertEqual(db.query("SELECT COUNT(*) AS n FROM blocked_ips", one=True)["n"], 0)
        clear_tables()
        ingest.read_once(self.log, "app", "app", block=True)
        self.assertEqual(db.query("SELECT COUNT(*) AS n FROM blocked_ips", one=True)["n"], 1)

    def test_follow_handles_rotation(self):
        self.write([])
        stop = threading.Event()
        t = threading.Thread(target=ingest.follow, args=(self.log, "app", "app"),
                             kwargs={"from_start": True, "poll": 0.05, "stop": stop.is_set})
        t.start()
        try:
            with open(self.log, "a", encoding="utf-8") as f:
                f.writelines(app_line(s) for s in range(3))
            time.sleep(0.5)
            if os.name == "nt":
                # Windows can't rename a file another process holds open, so rotate the way
                # copytruncate does: empty the file in place, then keep writing.
                open(self.log, "w").close()
                time.sleep(0.4)
            else:
                os.replace(self.log, self.log + ".1")      # logrotate default: rename, new file
            with open(self.log, "a", encoding="utf-8") as f:  # the attack continues after rotation
                f.writelines(app_line(s) for s in range(3, 6))
            deadline = time.time() + 5
            while time.time() < deadline and not db.get_alerts():
                time.sleep(0.1)
        finally:
            stop.set()
            t.join(5)
        self.assertEqual(len(db.get_login_attempts()), 6)
        self.assertEqual(len(db.get_alerts()), 1)


class _Capture(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Capture.received.append(json.loads(body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class NotifierTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _Capture)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/hook"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        clear_tables()
        _Capture.received.clear()

    def test_payload_sent_to_webhook(self):
        alert = {"id": 1, "timestamp": "t", "username": "root", "ip_address": "203.0.113.7", "attempts": 6,
                 "risk": "HIGH", "source": "ssh"}
        notifier.send(alert, url=self.url, wait=True)
        self.assertEqual(len(_Capture.received), 1)
        payload = _Capture.received[0]
        self.assertIn("203.0.113.7", payload["text"])
        self.assertEqual(payload["text"], payload["content"])
        self.assertEqual(payload["alert"]["attempts"], 6)

    def test_disabled_without_url_and_rejects_bad_scheme(self):
        self.assertIsNone(notifier.send({"x": 1}, url=""))
        self.assertIsNone(notifier.send({"x": 1}, url="file:///etc/passwd"))

    def test_unreachable_webhook_does_not_raise(self):
        alert = {"username": "u", "ip_address": "203.0.113.9", "attempts": 5}
        with self.assertLogs("notifier", level="ERROR") as cm:
            notifier.send(alert, url="http://127.0.0.1:9/nothing-listens-here", wait=True)
        self.assertIn("Alert notification failed", cm.output[0])
        self.assertNotIn("127.0.0.1:9", cm.output[0])  # webhook URL (may hold a token) never logged

    def test_detector_notifies_once_per_attack(self):
        old = config.WEBHOOK_URL
        config.WEBHOOK_URL = self.url
        try:
            for s in range(7):
                at = datetime(2026, 12, 8, 11, 0, s)
                db.record_login("root", "203.0.113.50", "FAILED", at=at)
                check_bruteforce("root", "203.0.113.50", at=at, block=False)
            deadline = time.time() + 5
            while time.time() < deadline and not _Capture.received:
                time.sleep(0.05)
            time.sleep(0.3)
        finally:
            config.WEBHOOK_URL = old
        self.assertEqual(len(_Capture.received), 1)


class JsonLoggingTests(unittest.TestCase):

    def test_json_lines_with_fields(self):
        record = logging.LogRecord("detector", logging.WARNING, __file__, 1, "attack from %s", ("203.0.113.7",), None)
        record.event, record.ip, record.failed = "attack_detected", "203.0.113.7", 5
        out = json.loads(JsonFormatter().format(record))
        self.assertEqual(out["msg"], "attack from 203.0.113.7")
        self.assertEqual((out["level"], out["event"], out["ip"], out["failed"]),
                         ("WARNING", "attack_detected", "203.0.113.7", 5))
        self.assertNotIn("user", out)


class AdminPasswordTests(unittest.TestCase):

    def test_no_hard_coded_admin_password(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.py"),
                  encoding="utf-8") as f:
            self.assertNotIn("prabhav", f.read())
        self.assertNotIn("token_urlsafe", open(os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "config.py"), encoding="utf-8").read())  # no generated default either


if __name__ == "__main__":
    unittest.main()
