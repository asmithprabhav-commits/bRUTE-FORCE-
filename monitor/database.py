import sqlite3
from contextlib import closing
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

import config

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def fmt(dt):
    return dt.strftime(TIME_FORMAT)


def now_str():
    return fmt(datetime.now())


def get_connection():
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row  # row["username"] jaise access ke liye
    return conn


# ek hi helper se saari queries chalengi -> har jagah connect/close likhne ki zarurat nahi
def query(sql, params=(), one=False, commit=False):
    with closing(get_connection()) as conn:
        cur = conn.execute(sql, params)
        if commit:
            conn.commit()
            return cur.lastrowid
        rows = cur.fetchall()
        if one:
            return rows[0] if rows else None
        return rows


def initialize_database():
    with closing(get_connection()) as conn:
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL);

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                status TEXT NOT NULL,        -- SUCCESS / FAILED / BLOCKED
                source TEXT NOT NULL DEFAULT 'web');   -- web / app log / ssh log

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                risk TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'web');

            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip_address TEXT PRIMARY KEY,
                blocked_at TEXT NOT NULL,
                blocked_until TEXT NOT NULL,
                reason TEXT NOT NULL);

            -- detection query har login pe chalti h, index se fast rahegi
            CREATE INDEX IF NOT EXISTS idx_attempts_ip_time ON login_attempts (ip_address, timestamp);
        ''')

        # migrate databases created before the `source` column existed
        for table in ("login_attempts", "alerts"):
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if "source" not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN source TEXT NOT NULL DEFAULT 'web'")

        # demo users ka sirf hash save karo
        for username, password in config.DEMO_USERS.items():
            conn.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                         (username, generate_password_hash(password)))
        conn.commit()


# ---------- users ----------

def get_password_hash(username):
    row = query("SELECT password_hash FROM users WHERE username = ?", (username,), one=True)
    return row["password_hash"] if row else None


# ---------- login attempts ----------

def record_login(username, ip_address, status, at=None, source="web"):
    """`at` is the event time (ingested logs keep their own timestamps); default: now."""
    query("INSERT INTO login_attempts (timestamp, username, ip_address, status, source) VALUES (?, ?, ?, ?, ?)",
          (fmt(at) if at else now_str(), username, ip_address, status, source), commit=True)


def count_failed_since(ip_address, since, until=None):
    sql = "SELECT COUNT(*) AS n FROM login_attempts WHERE ip_address = ? AND status = 'FAILED' AND timestamp >= ?"
    params = [ip_address, since]
    if until:
        sql += " AND timestamp <= ?"
        params.append(until)
    return query(sql, params, one=True)["n"]


def get_login_attempts(limit=100):
    return query("SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,))


# ---------- alerts ----------

def last_alert_time(ip_address):
    row = query("SELECT MAX(timestamp) AS t FROM alerts WHERE ip_address = ?", (ip_address,), one=True)
    return row["t"]


def create_alert(username, ip_address, attempts, risk="HIGH", at=None, source="web"):
    """Insert an alert and return it as a dict (used for notifications)."""
    ts = fmt(at) if at else now_str()
    alert_id = query("INSERT INTO alerts (timestamp, username, ip_address, attempts, risk, source) VALUES (?, ?, ?, ?, ?, ?)",
                     (ts, username, ip_address, attempts, risk, source), commit=True)
    return {"id": alert_id, "timestamp": ts, "username": username, "ip_address": ip_address,
            "attempts": attempts, "risk": risk, "source": source}


def get_alerts(limit=100):
    return query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))


# ---------- blocked IPs ----------

def block_ip(ip_address, minutes, reason):
    now = datetime.now()
    query("INSERT OR REPLACE INTO blocked_ips (ip_address, blocked_at, blocked_until, reason) VALUES (?, ?, ?, ?)",
          (ip_address, fmt(now), fmt(now + timedelta(minutes=minutes)), reason), commit=True)


def get_active_block(ip_address):
    return query("SELECT * FROM blocked_ips WHERE ip_address = ? AND blocked_until > ?",
                 (ip_address, now_str()), one=True)


def unblock_ip(ip_address):
    query("DELETE FROM blocked_ips WHERE ip_address = ?", (ip_address,), commit=True)


def get_blocked_ips():
    return query("SELECT * FROM blocked_ips WHERE blocked_until > ? ORDER BY blocked_at DESC", (now_str(),))


# ---------- dashboard data ----------

def get_statistics():
    attempts = query("SELECT status, COUNT(*) AS n FROM login_attempts GROUP BY status")
    by_status = {r["status"]: r["n"] for r in attempts}
    alerts = query("SELECT COUNT(*) AS n, COUNT(DISTINCT ip_address) AS ips FROM alerts", one=True)
    blocked = query("SELECT COUNT(*) AS n FROM blocked_ips WHERE blocked_until > ?", (now_str(),), one=True)
    return {
        "total_logins": sum(by_status.values()),
        "successful_logins": by_status.get("SUCCESS", 0),
        "failed_logins": by_status.get("FAILED", 0),
        "blocked_requests": by_status.get("BLOCKED", 0),
        "total_attacks": alerts["n"],
        "suspicious_ips": alerts["ips"],
        "blocked_ips": blocked["n"],
    }


# last N minute ka per-minute count (chart ke liye)
def get_activity(minutes=30):
    now = datetime.now().replace(second=0, microsecond=0)
    start = now - timedelta(minutes=minutes - 1)
    rows = query('''SELECT substr(timestamp, 1, 16) AS minute, status, COUNT(*) AS n
                    FROM login_attempts WHERE timestamp >= ? GROUP BY minute, status''', (fmt(start),))
    buckets = {}
    for i in range(minutes):
        key = (start + timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M")
        buckets[key] = {"minute": key[11:], "SUCCESS": 0, "FAILED": 0, "BLOCKED": 0}
    for r in rows:
        if r["minute"] in buckets and r["status"] in buckets[r["minute"]]:
            buckets[r["minute"]][r["status"]] = r["n"]
    return list(buckets.values())
