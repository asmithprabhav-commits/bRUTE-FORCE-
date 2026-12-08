# Changelog

## [Unreleased]

### Added
- Live log ingestion (`ingest.py`) for OpenSSH and app logs, with replay or `--follow`, rotation handling and event-time detection.
- Webhook alert notifications (Slack, Discord, ntfy, custom), sent in the background without logging the URL.
- Structured JSON-lines logging (`BFD_LOG_FORMAT=json`).
- `source` column for login attempts and alerts (web, app or ssh), with automatic migration of existing databases.
- 16 new tests (34 in total), sample logs, `.env.example`, Dockerfile (waitress, non-root).
- CI on Python 3.10, 3.11 and 3.12: lint, tests, sample-log replay, dependency vulnerability scan, Docker build and smoke test. CodeQL code scanning and Dependabot.
- SECURITY.md, issue and pull request templates.

### Changed
- App folder renamed from `BRUTE FORCE DETECTOR/` to `monitor/` (no spaces in paths).
- Admin password is no longer hard-coded: a random one is generated per start unless `BFD_ADMIN_PASSWORD` is set. The default admin username is now `admin-panel`.

## 1.0.0 (2026-12-01)
- Flask app with real authentication, sliding-window detection, IP blocking, admin dashboard, JSON API, CSV export and 18 tests.
