# Brute-Force Login Monitor

Real-time detection of brute-force login attacks. It watches logins from its own web app **and from real authentication logs** (OpenSSH `auth.log` or an app log), raises an alert when an IP fails too often inside a time window, can block the attacker, sends a webhook notification, and shows everything on a live dashboard.

Built with **Python, Flask and SQLite**, with a plain HTML/CSS/JavaScript dashboard (no frontend frameworks or chart libraries).

![Admin Panel dashboard](docs/screenshots/dashboard.png)

| Home page and Menu | Login Lab after an attack is detected |
|---|---|
| ![Home page with the Menu open](docs/screenshots/home.png) | ![Login Lab showing the blocked message](docs/screenshots/login-blocked.png) |

The screenshots use sample data. Attacking IPs come from the reserved documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---

## Problem

Password guessing is still one of the most common attacks on login pages and SSH servers. Attackers try many passwords quickly from one machine. A small team needs to know **when** it happens, **who** is doing it, and to stop it, without running a full SIEM.

## Solution

A small, self-hosted monitor that applies one clear rule (by default, **5 failed logins from the same IP within 60 seconds** is an attack) to two kinds of input:

1. **Live web logins** through the included Login Lab app: attacks are detected on the failing request, and the IP is blocked with HTTP 429.
2. **Existing authentication logs**: `ingest.py` reads or follows (`tail -f`) an OpenSSH or app log, keeps each event's real timestamp, and raises the same alerts.

Every alert is stored, logged (optionally as JSON lines for a SIEM) and can be pushed to Slack, Discord or any webhook.

---

## Features

- **Sliding-window detection** per source IP, with configurable threshold, window and block time.
- **Live log ingestion** of OpenSSH (`Failed password` / `Accepted ...`, classic syslog or ISO timestamps, IPv4 and IPv6) and app logs. It follows the file like `tail -f` and survives log rotation.
- **Event-time detection:** replayed logs are judged by when attempts actually happened, not when they were read.
- **IP tracking and blocking:** an attack raises one HIGH alert and blocks the IP for the web app (HTTP 429 even with the right password). Log ingestion only records alerts unless `--block` is given.
- **Webhook alert notifications** (Slack, Discord, ntfy or your own endpoint). They're sent in the background, so a slow or broken webhook never delays a login, and the webhook URL is never written to logs.
- **Structured logging:** human-readable text or JSON lines (`BFD_LOG_FORMAT=json`) with fields such as `event`, `ip`, `user`, `failed`, `source`.
- **Protected admin dashboard:** live stats, a 30-minute activity chart, blocked IPs with one-click **Unblock**, alerts with their source (web, app or ssh) and recent logins. It refreshes every 3 seconds.
- **Real authentication:** salted password hashes (Werkzeug), session cookies set `HttpOnly` and `SameSite=Lax`, and **no default admin credentials** (the Admin Panel is disabled until you set a password). After sign-in, redirects only go to an allowlisted page.
- **JSON API and CSV export** of alerts.
- **Tested:** 36 automated tests. CI on Python 3.10, 3.11 and 3.12 also runs a lint, a dependency vulnerability scan, CodeQL code scanning and a Docker build with a smoke test.

---

## Architecture

```mermaid
flowchart LR
    U[Browser / attacker] -->|POST /login| APP[Flask app<br/>app.py]
    L[(auth.log / app log)] -->|tail -f, rotation-safe| ING[ingest.py<br/>parse ssh / app lines]
    APP --> DET{detector.py<br/>≥ THRESHOLD failures<br/>in TIME_WINDOW?}
    ING --> DET
    APP <--> DB[(SQLite<br/>login_attempts · alerts · blocked_ips)]
    ING --> DB
    DET -->|yes: one alert per attack| DB
    DET -->|optional block| DB
    DET --> N[notifier.py<br/>webhook, background thread]
    DET --> LOG[security.log<br/>text or JSON lines]
    ADMIN[Admin dashboard] -->|/api/*, every 3 s| APP
    N --> W[(Slack / Discord / ntfy / custom)]
```

| Module | Responsibility |
|---|---|
| `app.py` | Flask routes: Login Lab, admin sign-in, dashboard, JSON API, CSV export |
| `detector.py` | Sliding-window rule, one alert per attack, optional block, notification |
| `ingest.py` | Log parsers (OpenSSH, app), one-shot replay and live follow with rotation handling |
| `notifier.py` | Webhook payload and non-blocking delivery |
| `logging_setup.py` | Text or JSON-lines logging to console and file |
| `database.py` | SQLite schema (with automatic migration), queries, statistics |
| `config.py` | Every setting, overridable by environment variables |

---

## Getting started

**Requirements:** Python 3.10 or newer.

```bash
git clone https://github.com/asmithprabhav-commits/bRUTE-FORCE-.git
cd bRUTE-FORCE-/monitor
pip install -r requirements.txt
export BFD_ADMIN_PASSWORD='choose-a-strong-password'   # Windows: set BFD_ADMIN_PASSWORD=...
python app.py
```

There are no default admin credentials. The Admin Panel stays disabled until `BFD_ADMIN_PASSWORD` is set (username `admin-panel`, or `BFD_ADMIN_USER`). The Login Lab works either way. Then open:

| Page | URL | Access |
|---|---|---|
| Home | http://127.0.0.1:5000/ | Public |
| Login Lab | http://127.0.0.1:5000/login | Public |
| Admin Panel (dashboard) | http://127.0.0.1:5000/dashboard | Admin only |
| About / Demo Guide | http://127.0.0.1:5000/about, /guide | Public, in the **Menu** |

Login Lab demo accounts: `admin` / `Admin@123` and `analyst` / `Analyst@123`. These are throwaway lab users that only exist inside the demo.

### Try an attack

1. Open **Menu → Admin Panel** and sign in as `admin-panel` with your `BFD_ADMIN_PASSWORD`.
2. In another tab, open the **Login Lab** and enter a wrong password **5 times within 60 seconds**.
3. The 5th attempt is detected and your IP is **blocked for 5 minutes** (HTTP 429, even with the right password).
4. The alert appears on the dashboard. Click **Unblock** to restore access.

### Ingest real authentication logs

```bash
# replay a log once (sample logs use documentation IP ranges)
python ingest.py --file sample_logs/ssh_auth.log --format ssh
python ingest.py --file sample_logs/app.log --format app

# watch a live SSH log (Linux; needs read access, e.g. run as a user in the adm group)
python ingest.py --file /var/log/auth.log --format ssh --follow
```

Replaying the bundled samples gives:

```
read 10 lines, 8 login events, 1 new alert(s)     # ssh_auth.log: 203.0.113.99, 5 failures in 15 s
read 9 lines, 9 login events, 1 new alert(s)      # app.log: 203.0.113.7, 5 failures in 17 s
```

Alerts from ingested logs appear on the same dashboard, with `source` set to `ssh` or `app`. Ingestion does not block anyone by default, because blocking only applies to this web app. Use `--block` to add attacking IPs to the app's block list too.

### Webhook notifications

```bash
export BFD_WEBHOOK_URL="https://hooks.slack.com/services/..."   # or a Discord / ntfy / custom URL
python app.py
```

Each new alert POSTs JSON like `{"text": "...", "content": "...", "alert": {...}}`. Slack reads `text`, Discord reads `content`, and your own endpoint gets the raw `alert`.

### Docker

```bash
docker build -t bruteforce-monitor .
docker run -p 5000:5000 -e BFD_ADMIN_PASSWORD=change-me -v bfm-data:/data bruteforce-monitor
```

The image runs the app under `waitress` (a production WSGI server) as a non-root user, and stores the database and log in the `/data` volume.

---

## Configuration

Settings come from environment variables (see [`.env.example`](.env.example)):

| Variable | Default | Description |
|---|---|---|
| `BFD_THRESHOLD` | `5` | Failed logins that count as an attack |
| `BFD_WINDOW` | `60` | Time window in seconds |
| `BFD_BLOCK_MINUTES` | `5` | How long an attacking IP is blocked |
| `BFD_ADMIN_USER` | `admin-panel` | Dashboard admin username |
| `BFD_ADMIN_PASSWORD` | not set (Admin Panel disabled) | Dashboard admin password; required to use the Admin Panel |
| `BFD_SECRET_KEY` | random per start | Session signing key (set it to keep sessions across restarts) |
| `BFD_WEBHOOK_URL` | empty (off) | Webhook for alert notifications |
| `BFD_WEBHOOK_TIMEOUT` | `5` | Webhook timeout in seconds |
| `BFD_LOG_FORMAT` | `text` | `text` or `json` |
| `BFD_LOG_LEVEL` | `INFO` | Python logging level |
| `BFD_DATABASE` | `security.db` | SQLite database file |
| `BFD_LOG_FILE` | `security.log` | Log file |
| `BFD_HOST` / `BFD_PORT` | `127.0.0.1` / `5000` | Listen address |
| `BFD_DEBUG` | `0` | `1` enables Flask debug mode (never in production) |
| `BFD_TRUST_PROXY` | `0` | `1` reads the client IP from `X-Forwarded-For` (only behind your own proxy) |

---

## API

All `/api/*` and `/export/*` endpoints need an admin session and return **401** otherwise.

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/login` | Public. Form fields `username`, `password`. Returns 200 / 401 / 429 (+ `Retry-After`) |
| `POST` | `/admin/login` | Admin sign-in (form) |
| `POST` | `/admin/logout` | Sign out |
| `GET` | `/api/stats` | Totals for the dashboard cards |
| `GET` | `/api/alerts` | Latest alerts (including `source`) |
| `GET` | `/api/logins` | Latest login events |
| `GET` | `/api/blocked` | Currently blocked IPs |
| `GET` | `/api/activity` | Per-minute counts for the last 30 minutes |
| `POST` | `/api/blocked/unblock` | JSON `{"ip_address": "..."}` |
| `GET` | `/export/alerts.csv` | All alerts as CSV |

The public `/login` response deliberately reveals nothing useful to an attacker (no attempt count, limit or block time): `{"status": "...", "message": "..."}` only.

---

## Testing

```bash
cd monitor
python -m unittest discover -s tests -v
```

**36 tests**, run with a temporary database and log:

- `test_app.py` (20): pages and admin access, the open-redirect allowlist, the Admin Panel disabled without a password, login success and failure, hashing, detection at the threshold, blocking, per-IP isolation, unblocking, one alert per attack, stats and CSV.
- `test_monitoring.py` (16):
  - parsers (app; SSH classic and ISO timestamps; IPv6; year rollover; junk lines and invalid IPs ignored);
  - event-time replay (a burst alerts once; spread-out failures don't);
  - `--block` behaviour;
  - live follow across log rotation;
  - webhook payload, disabled or invalid URLs, an unreachable webhook (no crash, URL not logged), and one notification per attack;
  - JSON log format;
  - no default admin password.

Latest local run: `Ran 36 tests ... OK` on Python 3.12 (Windows). On Windows the rotation test uses truncate-in-place; Linux CI exercises rename-based rotation.

---

## Security considerations

- **Authorized use only.** Monitor and test only systems you own or are allowed to monitor.
- **Secrets stay out of code:** no default admin credentials, a random session key by default, and passwords and the webhook URL are never logged or printed.
- **Low-information login responses** and a `Retry-After` header on blocks.
- **The admin panel is protected by the same detector,** and local console access is never locked out, so the operator can always unblock.
- **Run behind HTTPS** (a reverse proxy) in any real deployment. Set `BFD_TRUST_PROXY=1` only when that proxy is yours, otherwise clients could spoof `X-Forwarded-For`.
- **Log files contain IPs and usernames.** Treat them as sensitive and don't commit them (`*.log` and `*.db` are git-ignored).

## Limitations

- **Per-IP detection only:** distributed attacks (many IPs, few attempts each) and password spraying across users are not detected.
- **Blocking only protects this web app.** For SSH, the monitor alerts but does not change firewall rules (see Future improvements).
- **One admin account,** configured by environment variables.
- **SQLite suits a single host.** Several servers would need a shared store such as PostgreSQL or Redis.
- **Not verified on a real network:** the Docker image is built and smoke-tested in CI, not on the author's machine (Docker isn't installed there). The webhook is tested against a local HTTP server, not a live Slack or Discord workspace.

## Future improvements

- Per-username and subnet rules to catch spraying and distributed attacks
- Optional firewall integration (e.g. `nftables` set or `fail2ban` action) for SSH blocks
- Increasing block times for repeat offenders
- Multiple admin accounts with roles

---

## Contributing

Issues and pull requests are welcome. Please run `ruff check monitor` and the tests before opening a PR, and never include real IP addresses or production logs. Use the documentation ranges listed above. See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.
