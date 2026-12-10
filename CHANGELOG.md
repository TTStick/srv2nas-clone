# Changelog

All notable changes to this project are documented here.

## 1.2.0 — 2026-12-10

### Added

- Snapshot browser with safe file downloads, NAS path copy, and snapshot deletion.
- Webhook notifications for failures, recovery, and optional success events.
- Per-job rsync excludes, bandwidth limit, and transport compression.
- Missed-schedule catch-up (within 24 hours of the missed slot).
- Settings page: admin password change, notification configuration, maintenance cleanup.
- Container keys page: source, fingerprint, permissions, public-key copy, rotation.
- Audit log entries for authentication, key/host changes, deletions, and settings changes.
- Daily maintenance and startup cleanup for old logs and failed partials.

### Security

- Upgraded Flask to 3.1.3 and cryptography to 50.0.0.
- Moved the runtime image to Alpine 3.25 with OpenSSH 10.6 and removed runtime pip.
- Runtime container refuses UID 0; PUID/PGID are baked into the image at build time.
- Strict host/username validation; host-key and SSH-option injection guards.
- Race-safe login rate limiting and unknown-user timing mitigation.
- Open-redirect, response-header injection, and webhook redirect protections.
- Bounded remote command/rsync output and snapshot directory listings.
- Snapshot downloads forced to `application/octet-stream` with sanitized filenames.
- Explicit SQL updates; no dynamic SQL column concatenation.

## 1.1.0

- Per-server key management and host fingerprint pinning.
- Daily/weekly scheduling, one-off runs, logs, retention, and hardlink snapshots.
- Docker hardening and setup/login/CSRF.
