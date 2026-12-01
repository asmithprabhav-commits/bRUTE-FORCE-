# Brute Force Detector

A web-based security monitoring tool that detects brute-force login attacks in real time, blocks the attacking IP address, and shows everything on a live dashboard.

Built with **Python, Flask and SQLite**, with a plain HTML/CSS/JavaScript frontend. There are no frontend frameworks or chart libraries.

![Admin Panel dashboard](docs/screenshots/dashboard.png)

---

## Screenshots

| Home page and Menu | Login Lab after an attack is detected |
|---|---|
| ![Home page with the Menu open](docs/screenshots/home.png) | ![Login Lab showing the blocked message](docs/screenshots/login-blocked.png) |

The dashboard screenshot uses sample data. Attacking IPs are from the reserved documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---

## Features

- **Real authentication:** demo accounts with salted password hashes (Werkzeug `generate_password_hash` / `check_password_hash`). Plain-text passwords are never stored.
- **Sliding-window detection:** counts failed logins per source IP inside a configurable time window (default: 5 failures in 60 seconds).
- **Automatic response:** an attack raises a HIGH alert and blocks the IP for a configurable time (default 5 minutes). Requests from a blocked IP get **HTTP 429**, even with the correct password.
- **Protected admin panel:** the dashboard and API need an admin sign-in (session-based). Failed admin sign-ins go through the same detector. Local console access is never locked out, so the operator can always unblock.
- **One alert per attack:** repeated failures in the same window don't flood the alert table.
- **Live dashboard:** stats, a 30-minute activity chart (success / failed / blocked), blocked IPs with a one-click **Unblock**, alerts and recent login events. It updates every 3 seconds without reloading the page.
- **CSV export** of all alerts for reporting.
- **Audit log:** every login, detection and block is written to `security.log`.
- **JSON API** for every piece of data on the dashboard.
- **Configurable** through environment variables, with no code changes needed.
- **Tested:** 18 automated tests cover login, detection, blocking, unblocking, admin access and the API.

---

## How detection works

```
POST /login
   │
   ├─ IP currently blocked? ──yes──► record BLOCKED, return 429
   │
   ├─ check password against stored hash
   │      ├─ correct ─► record SUCCESS, return 200
   │      └─ wrong ───► record FAILED
   │
   └─ count FAILED attempts from this IP in the last TIME_WINDOW seconds
          ├─ below THRESHOLD ─► return 401
          └─ THRESHOLD or more ─► create HIGH alert (once per attack)
                                    block IP for BLOCK_MINUTES
                                    write to security.log
```

Failed attempts are looked up with an indexed query on `(ip_address, timestamp)`, so detection stays fast as the table grows.

---

## Project structure

```
BRUTE FORCE DETECTOR/
├── app.py              # Flask routes, login flow, API, CSV export, logging
├── detector.py         # Brute-force detection and blocking logic
├── database.py         # SQLite schema, queries, statistics
├── config.py           # All settings (overridable with environment variables)
├── requirements.txt
├── static/
│   └── style.css       # Shared stylesheet
├── templates/
│   ├── _navbar.html       # Shared navigation bar
│   ├── home.html          # Landing page
│   ├── about.html         # How it works, features, tech stack (Menu)
│   ├── guide.html         # Test accounts and demo steps (Menu)
│   ├── login.html         # Login Lab
│   ├── admin_login.html   # Admin sign-in
│   ├── dashboard.html     # Live monitoring dashboard (admin only)
│   └── 404.html
└── tests/
    └── test_app.py     # Automated tests (unittest)
```

`security.db` and `security.log` are created on first run and are ignored by Git.

---

## Getting started

**Requirements:** Python 3.10 or newer

```bash
git clone https://github.com/asmithprabhav-commits/bRUTE-FORCE-.git
cd "bRUTE-FORCE-/BRUTE FORCE DETECTOR"
pip install -r requirements.txt
python app.py
```

Then open:

| Page | URL | Access |
|---|---|---|
| Home | http://127.0.0.1:5000/ | Public |
| Login Lab | http://127.0.0.1:5000/login | Public |
| Admin Panel (dashboard) | http://127.0.0.1:5000/dashboard | Admin only |
| About | http://127.0.0.1:5000/about | Public, in the **Menu** |
| Demo Guide | http://127.0.0.1:5000/guide | Public, in the **Menu** |

The public pages show only what a visitor needs. Project details, test accounts and the Admin Panel are under the **Menu** in the navigation bar.

### Demo accounts

| Purpose | Username | Password |
|---|---|---|
| Login Lab user | `admin` | `Admin@123` |
| Login Lab user | `analyst` | `Analyst@123` |
| Dashboard admin | `asmi` | `prabhav` |

The admin password is never shown on the website. When the default is in use, it is printed in the terminal at startup:

```
WARNING  app  Default admin login in use -> asmi / prabhav  (set BFD_ADMIN_PASSWORD to change)
```

Set `BFD_ADMIN_PASSWORD` to use your own admin password.

### Try it

1. Open **Menu → Admin Panel** and sign in as `asmi`.
2. In another tab, open the **Login Lab** and sign in with `admin` / `Admin@123`. It shows as **SUCCESS** on the dashboard.
3. Enter a wrong password **5 times within 60 seconds**.
4. On the 5th attempt the attack is detected and your IP is **blocked for 5 minutes**.
5. Try the correct password: it is rejected with **429**.
6. On the **Dashboard**, click **Unblock** to restore access.

---

## Configuration

All settings live in `config.py` and can be overridden with environment variables:

| Variable | Default | Description |
|---|---|---|
| `BFD_THRESHOLD` | `5` | Failed logins that count as an attack |
| `BFD_WINDOW` | `60` | Time window in seconds |
| `BFD_BLOCK_MINUTES` | `5` | How long an attacking IP is blocked |
| `BFD_DATABASE` | `security.db` | SQLite database file |
| `BFD_LOG_FILE` | `security.log` | Audit log file |
| `BFD_HOST` | `127.0.0.1` | Address to listen on |
| `BFD_PORT` | `5000` | Port |
| `BFD_DEBUG` | `0` | Set to `1` for Flask debug mode |
| `BFD_ADMIN_USER` | `asmi` | Dashboard admin username |
| `BFD_ADMIN_PASSWORD` | `prabhav` | Dashboard admin password |
| `BFD_SECRET_KEY` | random | Key used to sign session cookies (set it to keep sessions across restarts) |
| `BFD_TRUST_PROXY` | `0` | Set to `1` to read the client IP from `X-Forwarded-For` behind a reverse proxy |

Example (Windows):

```bat
set BFD_THRESHOLD=3
set BFD_BLOCK_MINUTES=1
python app.py
```

---

## API

All `/api/*` and `/export/*` endpoints need an admin session and return **401** otherwise.

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/login` | Public. Form fields `username`, `password`. Returns 200 / 401 / 429 |
| `POST` | `/admin/login` | Admin sign-in (form) |
| `POST` | `/admin/logout` | Sign out |
| `GET` | `/api/stats` | Totals for the dashboard cards |
| `GET` | `/api/alerts` | Latest 100 alerts |
| `GET` | `/api/logins` | Latest 100 login events |
| `GET` | `/api/blocked` | Currently blocked IPs |
| `GET` | `/api/activity` | Per-minute counts for the last 30 minutes |
| `POST` | `/api/blocked/unblock` | JSON `{"ip_address": "..."}` |
| `GET` | `/export/alerts.csv` | Download all alerts as CSV |
### Public login responses

The public `/login` endpoint deliberately reveals nothing useful to an attacker: no attempt count, no limit, no block time in the body.

| Result | HTTP | Body |
|---|---|---|
| Correct password | `200` | `{"status": "SUCCESS", "message": "Signed in successfully."}` |
| Wrong password | `401` | `{"status": "FAILED", "message": "Invalid username or password."}` |
| Attack detected / IP blocked | `429` | `{"status": "BLOCKED", "message": "Too many failed attempts. ..."}` plus a standard `Retry-After` header |

The full details (attempt counts, IPs, block times) are only visible to admins in the Admin Panel and the `/api/*` endpoints.

---

## Running the tests

```bash
cd "BRUTE FORCE DETECTOR"
python -m unittest discover -s tests -v
```

The tests use a temporary database, so your real data isn't touched.

---

## Database schema

| Table | Columns |
|---|---|
| `users` | `username`, `password_hash` |
| `login_attempts` | `id`, `timestamp`, `username`, `ip_address`, `status` (SUCCESS / FAILED / BLOCKED) |
| `alerts` | `id`, `timestamp`, `username`, `ip_address`, `attempts`, `risk` |
| `blocked_ips` | `ip_address`, `blocked_at`, `blocked_until`, `reason` |

---

## Limitations

- Detection is per IP address, so a **distributed attack** (many IPs, few attempts each) would not be caught.
- There is a single admin account configured through environment variables, with no user management.
- Requests from the local machine can always reach the admin sign-in, even when blocked. This is intentional, so the operator can't lock themselves out.
- SQLite is fine for a single server. A multi-server setup would need a shared store such as Redis or PostgreSQL.

## Future improvements

- Multiple admin accounts with roles
- Per-username detection to catch password spraying across many IPs
- Increasing block times for repeat offenders
- Email or Slack notifications for new alerts
- Docker image for one-command setup

---

## Disclaimer

This project is for **educational purposes**. Only test it on systems you own or have permission to test.
