"""Tests chalane ke liye (BRUTE FORCE DETECTOR folder ke andar se):

    python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest

# har test run ke liye alag temporary database aur log file
TMP = tempfile.mkdtemp()
os.environ["BFD_DATABASE"] = os.path.join(TMP, "test.db")
os.environ["BFD_LOG_FILE"] = os.path.join(TMP, "test.log")
os.environ["BFD_THRESHOLD"] = "5"
os.environ["BFD_WINDOW"] = "60"
os.environ.setdefault("BFD_ADMIN_PASSWORD", "test-only-admin-password")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
import database as db  # noqa: E402
from app import app  # noqa: E402


class BruteForceTests(unittest.TestCase):

    def setUp(self):
        # har test ke pehle tables khaali
        for table in ("login_attempts", "alerts", "blocked_ips"):
            db.query(f"DELETE FROM {table}", commit=True)
        self.client = app.test_client()

    def login(self, username, password, ip="10.0.0.1"):
        return self.client.post("/login", data={"username": username, "password": password},
                                environ_base={"REMOTE_ADDR": ip})

    def admin_login(self, password=None):
        return self.client.post("/admin/login", data={
            "username": config.ADMIN_USERNAME,
            "password": password or config.ADMIN_PASSWORD})

    # ---------- pages & admin access ----------

    def test_home_page_is_public(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_dashboard_requires_admin(self):
        res = self.client.get("/dashboard")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/admin/login", res.headers["Location"])

    def test_api_requires_admin(self):
        self.assertEqual(self.client.get("/api/stats").status_code, 401)
        self.assertEqual(self.client.get("/export/alerts.csv").status_code, 401)

    def test_admin_login_opens_dashboard(self):
        res = self.admin_login()
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_wrong_admin_password_rejected_and_logged(self):
        res = self.admin_login(password="wrong")
        self.assertEqual(res.status_code, 401)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(db.get_login_attempts()[0]["status"], "FAILED")

    def test_no_open_redirect_after_admin_login(self):
        # "/\evil.com" passes a naive startswith("/") check but browsers treat it as //evil.com
        for target in ("/\\evil.example", "//evil.example", "https://evil.example", "/dashboard"):
            self.client.post("/admin/logout")
            res = self.client.post("/admin/login", data={"username": config.ADMIN_USERNAME,
                                                         "password": config.ADMIN_PASSWORD, "next": target})
            self.assertEqual(res.status_code, 302, target)
            self.assertEqual(res.headers["Location"], "/dashboard", target)

    def test_admin_panel_disabled_without_password(self):
        old = config.ADMIN_ENABLED
        config.ADMIN_ENABLED = False
        try:
            res = self.client.post("/admin/login", data={"username": "x", "password": "y"})
            self.assertEqual(res.status_code, 503)
            self.assertIn("BFD_ADMIN_PASSWORD", res.get_data(as_text=True))
        finally:
            config.ADMIN_ENABLED = old

    def test_unknown_page_404(self):
        self.assertEqual(self.client.get("/nope").status_code, 404)

    def test_public_pages(self):
        for path in ("/", "/login", "/about", "/guide", "/admin/login"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_admin_password_not_on_any_page(self):
        for path in ("/", "/login", "/about", "/guide", "/admin/login"):
            self.assertNotIn(config.ADMIN_PASSWORD, self.client.get(path).get_data(as_text=True), path)

    # ---------- login lab & detection ----------

    def test_correct_password_succeeds(self):
        res = self.login("admin", config.DEMO_USERS["admin"])
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["status"], "SUCCESS")

    def test_wrong_password_fails(self):
        res = self.login("admin", "wrong")
        self.assertEqual(res.status_code, 401)
        self.assertEqual(res.get_json()["status"], "FAILED")

    def test_public_response_reveals_nothing(self):
        # attacker ko count / limit / IP kuch nahi pata chalna chahiye
        body = self.login("admin", "wrong").get_json()
        self.assertEqual(set(body), {"status", "message"})

    def test_passwords_are_hashed(self):
        stored = db.get_password_hash("admin")
        self.assertNotEqual(stored, config.DEMO_USERS["admin"])

    def test_attack_detected_at_threshold(self):
        for _ in range(config.THRESHOLD - 1):
            self.assertEqual(self.login("admin", "wrong").status_code, 401)
        res = self.login("admin", "wrong")
        self.assertEqual(res.status_code, 429)
        self.assertIn("Retry-After", res.headers)
        self.assertEqual(len(db.get_alerts()), 1)
        self.assertEqual(db.get_alerts()[0]["attempts"], config.THRESHOLD)

    def test_ip_blocked_after_attack(self):
        for _ in range(config.THRESHOLD):
            self.login("admin", "wrong")
        # sahi password bhi ab reject hona chahiye
        res = self.login("admin", config.DEMO_USERS["admin"])
        self.assertEqual(res.status_code, 429)
        self.assertEqual(res.get_json()["status"], "BLOCKED")

    def test_other_ip_not_affected(self):
        for _ in range(config.THRESHOLD):
            self.login("admin", "wrong", ip="10.0.0.1")
        res = self.login("admin", config.DEMO_USERS["admin"], ip="10.0.0.2")
        self.assertEqual(res.get_json()["status"], "SUCCESS")

    def test_unblock(self):
        for _ in range(config.THRESHOLD):
            self.login("admin", "wrong")
        self.admin_login()
        self.client.post("/api/blocked/unblock", json={"ip_address": "10.0.0.1"})
        self.assertEqual(self.login("admin", config.DEMO_USERS["admin"]).get_json()["status"], "SUCCESS")

    def test_one_alert_per_attack(self):
        for _ in range(config.THRESHOLD):
            self.login("admin", "wrong")
        db.unblock_ip("10.0.0.1")
        self.login("admin", "wrong")  # same window me ek aur failed attempt
        self.assertEqual(len(db.get_alerts()), 1)

    def test_stats_and_csv(self):
        self.login("admin", config.DEMO_USERS["admin"])
        self.login("admin", "wrong")
        self.admin_login()
        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["successful_logins"], 2)  # lab login + admin sign-in, dono audit me
        self.assertEqual(stats["failed_logins"], 1)
        csv = self.client.get("/export/alerts.csv")
        self.assertEqual(csv.mimetype, "text/csv")
        self.assertTrue(csv.data.startswith(b"id,timestamp"))


if __name__ == "__main__":
    unittest.main()
