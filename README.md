# NetAudit

A single-file Python network scanner and weakness analyzer. Standard library
only (plus optional `reportlab` for PDF reports). Scans a network, identifies
what's open, flags common misconfigurations, and reports findings by severity
with a plain-language fix for each one.

**This is a detection/enumeration tool, not an exploitation tool.** It reports
what is reachable and misconfigured; it does not attempt to break into
anything. The one exception, `--check-default-creds`, tries a short list of
extremely common default credentials **exactly once per service** — it is not
a brute forcer and never loops through wordlists.

> **Only run this against networks and devices you own or are explicitly
> authorized to test.** Scanning other people's networks without permission is
> illegal in most jurisdictions. The tool asks for confirmation before running
> unless you pass `-y`.

## Installing (system-wide, like `nmap`)

```bash
git clone https://github.com/AMG-ir/netaudit.git && cd netaudit
sudo ./install.sh
```

This builds an isolated virtual environment under `/opt/netaudit` (so it never
touches your system Python packages) and symlinks the `netaudit` command into
`/usr/local/bin`, the same way installing `nmap` from a package manager gives
you an `nmap` command from anywhere. After that:

```bash
netaudit --help
netaudit 192.168.1.0/24 --all
```

To remove it: `sudo ./uninstall.sh`.

### Updating an existing install

```bash
cd netaudit        # the directory you originally cloned into
./update.sh
```

That pulls the latest code and reinstalls in one step. (Under the hood it's
just `git pull && sudo ./install.sh` - `install.sh` doubles as the updater,
and it force-reinstalls so a code change is always picked up even between
versions that didn't bump the version number.)

### Alternative: just run the script directly, no install

```bash
pip install reportlab --break-system-packages   # only needed for --pdf
python3 netaudit.py 192.168.1.0/24 --all
```

### Alternative: pip install into your own venv

```bash
python3 -m venv venv && source venv/bin/activate
pip install .[pdf]
netaudit --help
```

## Quick start

```bash
# Auto-detect your own subnet and run a default scan
netaudit

# Scan a specific network, full port range, with shares/creds/PDF
netaudit 192.168.1.0/24 --ports all --check-shares \
    --check-default-creds --pdf -o report.json

# Or turn on everything compatible at once (slower, thorough)
netaudit 192.168.1.0/24 --all
```

## What it does

1. **Discovery** — finds which hosts in the target range are up (TCP probes,
   no root required).
2. **Port scan** — TCP connect scan (`--ports common|all|1-1024|22,80,443`),
   optional UDP scan for common services (`--udp`).
3. **Analysis** — banners, TLS/cert checks (any port, not just 443), HTTP
   security headers, anonymous FTP, open Redis, SMB/NFS share enumeration,
   known-weak software versions, suspicious/backdoor-associated ports,
   IoT/camera/printer/ICS ports, UPnP/SSDP exposure, MAC vendor lookup, rough
   OS fingerprint (TTL heuristic).
4. **Report** — console output grouped by severity, optional JSON, PDF
   (`--pdf`), and an HTML host overview (`--map`).

## Notable flags

| Flag | What it does |
|---|---|
| `-p/--ports` | `common` (~130 ports), `all` (1–65535), or a custom list/range |
| `--udp` | Also probe common UDP services |
| `--check-shares` | Enumerate SMB/NFS/FTP shares reachable without credentials |
| `--check-default-creds` | Try a few default creds once each (HTTP Basic Auth, FTP) |
| `--mac-lookup` / `--fingerprint-os` | MAC+vendor / rough OS guess (local link only) |
| `--history` | Diff this scan against the last run of the *same* target scope |
| `--ignore PORT,IP:PORT,...` | Suppress findings you've already reviewed |
| `--pdf` / `--map` | Human-friendly PDF report / HTML host overview |
| `--telegram-token` / `--telegram-chat-id` | Send a scan summary to Telegram |
| `--install-cron 'SCHEDULE'` | Install a crontab entry to re-run this exact scan |
| `--config file.json` | Load defaults from JSON (strict allowlist — see below) |
| `-q/--quiet` | Suppress console output, for scripted/cron use |
| `--max-hosts N` | Safety cap on how many addresses a scan can expand to (default 4096) |

Run `netaudit --help` for the full categorized list, with examples and exit codes.

## Exit codes

For use in cron/CI/monitoring, where you want to branch on the result instead
of always getting exit `0`:

| Code | Meaning |
|---|---|
| `0` | Ran fine, nothing above INFO severity found |
| `1` | A usage/runtime error (bad `--ports` value, can't read config, etc.) |
| `2` | At least one CRITICAL finding |
| `3` | At least one HIGH finding (no CRITICAL) |

## Project layout

```
netaudit.py      the whole tool - scanning, analysis, reporting, CLI
pyproject.toml   packaging metadata (console_scripts entry point: netaudit -> netaudit:main)
install.sh       sudo installer AND updater: isolated venv under /opt/netaudit + /usr/local/bin symlink
update.sh        convenience wrapper: git pull + sudo ./install.sh in one command
uninstall.sh     removes what install.sh set up
README.md        this file
```

## Architecture

Everything lives in `netaudit.py`, organized into informal sections (grep for
the `# ----` banner comments): scanning, UDP scanning, OS fingerprinting,
MAC/vendor lookup, UPnP, service analysis, share discovery (SMB/NFS/FTP),
history/diff, PDF/HTML report building, config loading, and `main()`/CLI. A
custom argparse HelpFormatter groups flags into categories (target selection,
scanning, detection checks, reporting, automation, convenience, safety) for
`--help`. It is **not** split into separate modules — for a project this size
that's a reasonable next step if it keeps growing, but hasn't been done here.

Findings are plain dicts (`severity`, `port`, `title`, `fix`) collected per
host and passed through a single `add()` closure in `analyze_host()`. Shares,
MAC/vendor, and OS guesses are attached to the per-host dict alongside
`services` and `findings`.

## Known limitations

- **Multi-interface auto-detection is Linux-only** (via `ip addr`). On
  macOS/Windows, auto-detection falls back to a single best-guess IP/subnet,
  which can occasionally be wrong if multiple interfaces (e.g. a VPN) are up
  at once — pass the target explicitly to avoid ambiguity on those platforms.
- **MAC/vendor lookup and OS fingerprinting are heuristics**, not
  confirmations — ARP only works on the same local link, and TTL-based OS
  guessing is explicitly labeled low-confidence in the output.
- **UDP results carry an explicit confidence label** — a reply to a
  protocol-specific probe is high confidence; a reply to the generic
  fallback probe is labeled low confidence and should be verified manually.
- **The embedded OUI vendor table and version/CVE lists are small and
  static** — not a live feed, not exhaustive. Treat "known-weak version"
  findings as a prompt to check further, not a confirmed CVE match.
- **`--check-shares` and `--pdf` depend on external tools** (`smbclient`,
  `showmount`/nfs-common, `reportlab`) that aren't always installed;
  `--auto-install-tools` can install them but needs sudo/pip and will modify
  your system environment (see the flag's `--help` text for the venv caveat
  around `reportlab`).

## IDS/IPS operation

`ids_engine.py` supports `detect`, `recommend`, `temporary-block`, and
`enforce` modes. `ids_agent.py` connects normalized capture events to the
engine and SQLite alert storage. `packet_capture.py` requires Scapy plus the
platform capture provider. `ids_signatures.py` contains bounded, metadata-first
indicators for HTTP, DNS, SMB, SSH, and RDP.

The Web Monitor provides an IDS/IPS page for alert and rule review. Rule edits
are authenticated and protected by the Web session's CSRF token. Use Detect or
Dry-Run while establishing an allowlist; only then consider temporary blocking.
`firewall_adapters.FirewallEnforcer` auto-expires a block after its TTL and
refuses to block loopback or this host's own detected IP, but that is the only
built-in protection - it does **not** know your gateway, DNS server, or any
other address you rely on, so add those to your own allowlist before enabling
`enforce` mode on a live network.

## Web dashboard

```bash
python3 web_monitor.py --host 127.0.0.1 --port 8765
```

The first command asks for the password twice without displaying it. If no
auth file exists yet, the server instead bootstraps a random temporary
password on first startup and prints it to the console once - use that to log
in, and you will be required to change it before doing anything else (this is
enforced server-side, not just a reminder). The password is stored as
a salted PBKDF2-HMAC-SHA256 digest, sessions are server-side tokens with CSRF
protection on writes, and a login-attempt rate limit is enforced per source IP.

- A missing auth file is initialized with a random temporary password (shown
  once in the console at first startup) and a mandatory password-change flag
  that the server actually enforces - a session can't reach any other route
  until the password is changed. Do not expose the dashboard to a network
  before replacing it.

## Safety notes

- Every run (unless `-y`) asks you to confirm you own/are authorized to scan
  the target.
- `--max-hosts` (default 4096) blocks a CIDR — or the *combined* total across
  multiple targets given on one command line — from silently expanding into
  an enormous address list.
- `--config` only accepts an explicit allowlist of keys; it can **never** set
  `-y`, the target list, or `--install-cron`, so a config file can't bypass
  the safety prompts.
- A Telegram bot token used with `--install-cron` is stored in a `0600` file
  and referenced via `--config`, not written into crontab as plaintext.
