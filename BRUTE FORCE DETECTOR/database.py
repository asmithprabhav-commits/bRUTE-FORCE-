import sqlite3
from datetime import datetime

DATABASE = "security.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    # Login events table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    # Security alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            risk TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def record_login(username, ip_address, status):
    connection = get_connection()
    cursor = connection.cursor()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO login_attempts
        (timestamp, username, ip_address, status)
        VALUES (?, ?, ?, ?)
    """, (
        timestamp,
        username,
        ip_address,
        status
    ))

    connection.commit()
    connection.close()


def get_recent_failed_attempts(ip_address):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM login_attempts
        WHERE ip_address = ?
        AND status = 'FAILED'
        ORDER BY id DESC
        LIMIT 100
    """, (ip_address,))

    results = cursor.fetchall()

    connection.close()

    return results


def alert_already_exists(ip_address):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id
        FROM alerts
        WHERE ip_address = ?
        ORDER BY id DESC
        LIMIT 1
    """, (ip_address,))

    result = cursor.fetchone()

    connection.close()

    return result is not None


def create_alert(username, ip_address, attempts):
    connection = get_connection()
    cursor = connection.cursor()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO alerts
        (timestamp, username, ip_address, attempts, risk)
        VALUES (?, ?, ?, ?, ?)
    """, (
        timestamp,
        username,
        ip_address,
        attempts,
        "HIGH"
    ))

    connection.commit()
    connection.close()


def get_alerts():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM alerts
        ORDER BY id DESC
        LIMIT 100
    """)

    results = cursor.fetchall()

    connection.close()

    return results


def get_login_attempts():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM login_attempts
        ORDER BY id DESC
        LIMIT 100
    """)

    results = cursor.fetchall()

    connection.close()

    return results


def get_statistics():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*) AS count
        FROM alerts
    """)

    total_attacks = cursor.fetchone()["count"]

    cursor.execute("""
        SELECT COUNT(*)
        FROM alerts
        WHERE risk = 'HIGH'
    """)

    high_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(DISTINCT ip_address)
        FROM alerts
    """)

    suspicious_ips = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM login_attempts
    """)

    total_logins = cursor.fetchone()[0]

    connection.close()

    return {
        "total_attacks": total_attacks,
        "high_risk": high_risk,
        "suspicious_ips": suspicious_ips,
        "total_logins": total_logins
    }