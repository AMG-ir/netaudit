# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |
| < 1.0  | ❌ (upgrade first) |

Only the latest release receives security fixes. Update by pulling the latest
source and re-running `sudo ./install.sh` (or installing a newer `.deb`).

## Reporting a vulnerability

NetAudit is a network-security tool that runs with elevated privileges and can
mutate the local firewall. Please report security issues **privately** rather
than in a public issue:

- Use GitHub **Private vulnerability reporting** on this repository
  (Security → "Report a vulnerability"), or
- Email the maintainer privately if private reporting is unavailable:
  `Matin Ghorbani <Mating5686@gmail.com>`.

Include: affected version, a description, and steps to reproduce. Avoid posting
full exploits publicly.

### What counts as a security issue

Examples:

- The web dashboard exposing/leaking the password hash, sessions, or CSRF, or
  allowing unauthenticated access / SSRF / path traversal.
- Firewall enforcement blocking a host it should not (self-DoS) or being
  bypassable.
- Any code path that executes attacker-controlled input (shell injection,
  `eval`, unsafe deserialization).
- Local privilege escalation via the read-only agent (e.g. writing files as root
  through an attacker-controlled path/symlink).

### Response

- Acknowledgement as soon as practical.
- We aim to triage and, where confirmed, ship a fix in the next release.
- We may credit reporters (with permission) in the release notes.

## Hardening guidance for operators

- Run the dashboard behind a TLS-terminating reverse proxy
  (`deploy/nginx-netaudit-proxy.conf`) and bind the app to loopback only.
- Keep IDS in **Detect** mode until you have validated blocking in a lab;
  maintain an allowlist of your gateway/DNS/management IPs before enabling
  `enforce`.
- The IDS/CVE features are marked experimental; do not treat their output as a
  security guarantee.
