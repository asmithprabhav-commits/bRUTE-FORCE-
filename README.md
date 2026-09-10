# 🛡️ Brute Force Detection Dashboard

A beginner-friendly cybersecurity project built with **Python, Flask, SQLite, HTML, CSS, and JavaScript** to detect and monitor potential brute-force login attacks in real time.

The system records login attempts, automatically captures the client's IP address, analyzes failed login activity, and generates a high-risk security alert when multiple failed attempts occur within a short period.

---

## 📌 Project Overview

Brute-force attacks are a common cybersecurity threat where an attacker repeatedly attempts to guess a user's password.

This project demonstrates how a basic security monitoring system can:

- Record login attempts automatically
- Capture the client's IP address
- Monitor failed authentication attempts
- Detect suspicious login activity
- Generate security alerts
- Display security events through a web dashboard
- Store events in a SQLite database

The project is designed as an **educational cybersecurity lab** for understanding the fundamentals of security monitoring and brute-force detection.

---

## 🚀 Features

### 🔐 Login Monitoring

The application provides a test login page where login attempts are recorded automatically.

Each event contains:

- Timestamp
- Username
- IP address
- Login status

---

### 🌐 Real-Time IP Detection

The application automatically obtains the client's IP address using Flask's request information.

```python
ip_address = request.remote_addr
