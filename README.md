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
```

---

### 🚨 Brute-Force Detection

After every login attempt, the detector looks at the failed attempts from the same IP address.

If an IP address makes **5 or more failed attempts within 60 seconds**, the system:

- Flags the activity as a brute-force attack
- Creates a **HIGH** risk security alert
- Shows a warning on the login page straight away

Each IP address gets one alert, so the alerts table stays readable.

---

### 📊 Live Security Dashboard

The dashboard refreshes every 3 seconds and shows:

- **Total Login Events**: every attempt recorded
- **Total Attacks**: number of brute-force alerts
- **High Risk**: alerts marked as high risk
- **Suspicious IPs**: unique IP addresses that triggered an alert
- **Security Alerts** table: time, IP address, username, attempts and risk level
- **Recent Login Events** table: the latest 100 login attempts

---

### 🔌 JSON API

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Security dashboard |
| `/login` | GET | Test login page |
| `/login` | POST | Records a login attempt and runs detection |
| `/ip` | GET | Shows your current IP address |
| `/api/alerts` | GET | Latest 100 security alerts as JSON |
| `/api/logins` | GET | Latest 100 login events as JSON |

Example response from `POST /login`:

```json
{
  "username": "admin",
  "ip_address": "127.0.0.1",
  "status": "FAILED",
  "failed_attempts": 5,
  "bruteforce_detected": true
}
```

---

## 🛠️ Tech Stack

- **Python 3**: backend logic
- **Flask**: web server and API
- **SQLite**: stores login events and alerts
- **HTML, CSS, JavaScript**: login page and dashboard

---

## 📁 Project Structure

```
BRUTE FORCE DETECTOR/
├── app.py              # Flask routes: dashboard, login, API
├── database.py         # SQLite setup, queries and statistics
├── detector.py         # Brute-force detection logic
├── requirements.txt    # Python dependencies
└── templates/
    ├── dashboard.html  # Live monitoring dashboard
    └── login.html      # Test login page
```

`security.db` is created automatically the first time the app runs.

---

## ⚙️ How It Works

```
User submits login form
        │
        ▼
Flask records the attempt (timestamp, username, IP, status)
        │
        ▼
Detector counts failed attempts from that IP in the last 60 seconds
        │
        ├── fewer than 5 ──► "Login attempt recorded"
        │
        └── 5 or more ─────► HIGH risk alert saved + "BRUTE FORCE DETECTED"
                                     │
                                     ▼
                         Dashboard shows the alert
```

---

## 🚀 Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/asmithprabhav-commits/bRUTE-FORCE-.git
cd "bRUTE-FORCE-/BRUTE FORCE DETECTOR"
```

### 2. Install the dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the app

```bash
python app.py
```

### 4. Open it in your browser

- Login page: http://127.0.0.1:5000/login
- Dashboard: http://127.0.0.1:5000/

---

## 🧪 How to Test It

1. Open the **dashboard** in one browser tab.
2. Open the **login page** in another tab.
3. Submit the login form **5 times within 60 seconds**.
4. On the 5th attempt, the login page shows **🚨 BRUTE FORCE DETECTED**.
5. The dashboard shows the new alert within 3 seconds.

---

## 🔧 Configuration

You can change the detection rules in `detector.py`:

```python
THRESHOLD = 5      # failed attempts needed to trigger an alert
TIME_WINDOW = 60   # time window in seconds
```

---

## 🗄️ Database Schema

**login_attempts**

| Column | Type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| timestamp | TEXT | Time of the attempt |
| username | TEXT | Username entered |
| ip_address | TEXT | Client IP address |
| status | TEXT | Login result (`FAILED`) |

**alerts**

| Column | Type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| timestamp | TEXT | Time the alert was created |
| username | TEXT | Username targeted |
| ip_address | TEXT | Attacking IP address |
| attempts | INTEGER | Failed attempts counted |
| risk | TEXT | Risk level (`HIGH`) |

---

## ⚠️ Limitations

This is an educational lab, not a production security tool:

- Every login attempt is treated as **FAILED**. No real password is checked.
- Each IP address gets only one alert, even if it attacks again later.
- The app runs with `debug=True` on `0.0.0.0`. Do not expose it to the internet.
- Behind a proxy or load balancer, `request.remote_addr` shows the proxy's IP, not the client's.

---

## 🔮 Future Improvements

- Real user accounts with hashed passwords (e.g. bcrypt)
- Automatically block IPs after an alert
- Detect attacks spread across many IPs or usernames
- Email or Slack notifications for new alerts
- Charts showing attack activity over time
- Export alerts to CSV

---

## 📚 What I Learned

- How brute-force attacks work and how to spot them
- Time-window based detection using thresholds
- Logging security events into a database
- Building a Flask web app with a JSON API
- Showing security data on a live dashboard

---

## ⚖️ Disclaimer

This project is for **educational purposes only**. Only test it on systems you own or have permission to test.
