# Changelog

## [Unreleased]

### Added
- Live log ingestion (`ingest.py`) for OpenSSH and app logs, with replay or `--follow`, rotation handling and event-time detection.
- Webhook alert notifications (Slack, Discord, ntfy, custom), sent in the background without logging the URL.
- Structured JSON-lines logging (`BFD_LOG_FORMAT=json`).
- `source` column for login attempts and alerts (web, app or ssh), with automatic migration of existing databases.
- 18 new tests (36 in total), sample logs, `.env.example`, Dockerfile (waitress, non-root).
- CI on Python 3.10, 3.11 and 3.12: lint, tests, sample-log replay, dependency vulnerability scan, Docker build and smoke test. CodeQL code scanning and Dependabot.
- SECURITY.md, issue and pull request templates.

### Changed
- App folder renamed from `BRUTE FORCE DETECTOR/` to `monitor/` (no spaces in paths).
- No default admin credentials: the hard-coded password is removed, and the Admin Panel is disabled until `BFD_ADMIN_PASSWORD` is set. The default admin username is now `admin-panel`.

### Security
- The post-login redirect now uses an allowlist, so it no longer relies on Werkzeug encoding `/\evil.com`. Flagged by CodeQL (`py/url-redirection`). Defence in depth: the old check was not exploitable in practice, because the target was encoded to `/%5Cevil.example`.

## 1.0.0 (2026-12-01)
- Flask app with real authentication, sliding-window detection, IP blocking, admin dashboard, JSON API, CSV export and 18 tests.
