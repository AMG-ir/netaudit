# Changelog

All notable changes to NetAudit are documented here. The format follows
Keep-a-Changelog; the project uses semantic versioning.

## [1.0.0]

### Fixed — scanner core
- Service banner parsing no longer aborts the whole scan on a CRLF/whitespace-only
  banner (`IndexError`).
- Opportunistic TLS probe is skipped on known plaintext-only ports (telnet/DNS/TFTP/
  RPC/NetBIOS/SNMP/syslog/SSDP).
- HTTPS services on HTTP-classified ports (e.g. 8080/6443 speaking TLS) are no longer
  downgraded back to plain HTTP; the TLS result and server banner are preserved.
- `_option_was_supplied` now recognizes glued short options (`-p80`, `-t200`) in
  addition to `--ports=80`, so a profile/config no longer overrides an explicit choice.
- `diff_against_history` emits `old_ports` so the "newly observed network service"
  finding actually fires.
- Corrupt history files are backed up (`*.corrupt-<ts>`) instead of being silently
  discarded and overwritten.
- `os_fingerprint_ttl` reuses the platform-correct ping command (macOS/BSD ms vs s).
- Non-interactive confirmation and interface selection exit cleanly on EOF instead of
  raising `EOFError`.

### Fixed — web dashboard
- CSRF check fails **closed** (a missing/expired token no longer passes) and compares
  with `hmac.compare_digest`.
- `session_role` denies by default (a missing session no longer resolves to `admin`).
- Password change invalidates all sessions.
- `/api/me` returns the CSRF token so write actions survive a page reload.
- Job history is bounded; unexpected handler errors return 500 (not 400) and no longer
  leak tracebacks to the client.
- CSV exports (scanner + dashboard) neutralize spreadsheet formula injection.
- A single corrupt history row no longer breaks the whole history load.
- `ACTIVE_JOB_ID` is guarded by `JOB_LOCK`; the SQLite history write moved off
  `STATE_LOCK`; POST route matching is consistent (`urlparse` everywhere).
- Error responses carry security headers and no longer advertise the Python version.
- Scan port options validate through the scanner's own parser (accepts `common`/`all`).

### Fixed — IDS / IPS / firewall
- IDS pipeline is wired end-to-end (capture → engine → storage → dashboard); saved
  rules are applied live and revert correctly when removed.
- Per-destination port-sweep, failure-counted brute force, per-service brute force,
  per-destination beaconing; bounded `sources`/`last_alert`; honest block reporting.
- `enforce`/`temporary-block` no longer block on LOW-confidence signals (self-DoS
  guard); firewall commands run with a timeout; rules are `insert`ed (not appended)
  and IPv6 uses `ip6 saddr`; the default gateway is protected from blocking.
- `nft` rule-handle matching uses exact address tokens (no substring mis-deletion).
- IDS agent: `stop()` no longer closes the DB (start→stop→start works); a single
  reused SQLite connection; allowlist honored for signature alerts.
- Alerts persist `confidence`, `risk_score` and `status` (with a safe `ALTER TABLE`
  migration for existing databases).
- Signatures: TLS ciphertext is not parsed as HTTP; NTLM no longer flags every RDP
  session; legacy-SSH detection works in the server-banner direction.
- Packet capture now emits `src_port`, attaches bounded payload (512 bytes, only for
  ports with a rule), and takes a BPF filter.

### Fixed — endpoint agent / packaging
- `parse_unix_listeners` captures loopback, real address and PID; listener comparison
  ignores PID-only changes (service restarts are not false positives).
- `netstat` parsing accepts Linux `LISTEN` and UDP sockets; inventory commands no
  longer mix stderr into parsed stdout.
- Corrupt baseline is quarantined (bytes preserved) instead of silently overwritten;
  `save_baseline` uses an atomic, symlink-safe temp file.
- File-integrity scan skips symlinks (records them) and reduces a TOCTOU window by
  hashing through a single descriptor.
- `install.sh` detects a broken venv and rebuilds it safely (`--clear` only on a real
  venv; never destroys a non-venv directory).
- `update.sh` runs `git pull` as the invoking user even under sudo.
- `postinst` reloads/restarts the service; `prerm` disables it; `install_systemd_agent.sh`
  validates the interval and supports an optional unprivileged `User=`.
- `build-deb.sh` escapes the maintainer string for `sed`.

### Docs / release
- IDS and CVE/advisory are explicitly labeled experimental.
- Added `SECURITY.md`, `CHANGELOG.md`, and a sample nginx reverse-proxy config.
- Added a GitHub Actions workflow (unittest on Python 3.9–3.13, `bash -n`, `.deb` build).
- README: corrected the "single-file" claim, exit-code docs, distro wording
  ("Debian-based"), and expanded the Known-limitations section.

[1.0.0]: https://github.com/AMG-ir/netaudit
