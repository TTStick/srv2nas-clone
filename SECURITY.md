# Security Policy

## Supported versions

Security fixes are applied to the latest release line.

| Version | Supported |
| --- | --- |
| 1.2.x | ✅ |
| < 1.2 | ❌ |

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** for this repository.
Do not open a public issue for an unfixed security problem.

Include:

- affected version / commit
- a minimal reproduction or proof of concept
- impact and prerequisites
- relevant logs with secrets redacted

Never include real SSH private keys, passwords, backup contents, webhook tokens,
or NAS addresses in a report.

## Security model in one paragraph

The NAS is the client. It initiates outbound SSH/rsync connections to servers;
servers do not get inbound access to the NAS, its SSH agent, or its console
credentials. The console is a single-admin application intended for a trusted
LAN or a VPN/HTTPS reverse proxy. The container runs as a non-root user with a
read-only root filesystem, dropped capabilities, no Docker socket, and only the
`/data` and `/backups` volumes mounted read-write.

## In scope

Examples of issues we want to hear about:

- authentication/session bypass or CSRF
- path traversal or symlink escape in snapshot browsing/downloads
- command/option injection through SSH hosts, usernames, paths, or rsync options
- secret disclosure in logs, pages, API responses, or notifications
- container escape or privilege escalation from the app container
- SSRF beyond the intentionally admin-configured webhook target
- dependency or base-image vulnerabilities with a practical impact

## Out of scope

- an attacker who already has root/SSH access to the NAS host
- a compromised Docker daemon or Docker socket
- a weak/reused admin password
- exposing the console directly to the public internet over plain HTTP
- denial of service by a server deliberately sending enormous amounts of data
  (backups are expected to consume disk; configure retention and monitoring)
- vulnerabilities requiring a malicious administrator account

## Hardening checklist for operators

1. Put the console behind HTTPS if it is reachable beyond a trusted LAN/VPN.
2. Set `COOKIE_SECURE=1` when HTTPS is used.
3. Use a dedicated, read-only SSH account on each source server.
4. Verify SSH host-key fingerprints out of band before trusting them.
5. Encrypt the NAS volume holding `/data` and `/backups`; `/data` contains
   private keys and encrypted credentials.
6. Use a strong unique admin password and update it from Settings.
7. Keep the image and dependencies rebuilt/scanned regularly.
8. Run periodic restore drills from a snapshot.

## Release verification

For the 1.2.0 build we ran:

- unit tests (`20`)
- full password-auth SSH + rsync backup on the release image
- path traversal, symlink escape, response-header, redirect, rate-limit and
  webhook-redirect regression tests
- `pip-audit` for Python dependencies
- Trivy image scan for OS and Python packages
- Bandit static analysis

These are point-in-time results, not a guarantee for future builds.
