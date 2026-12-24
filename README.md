# NetAudit

A Python network scanner and weakness analyzer. Standard library only (plus
optional `reportlab` for PDF reports). The scanner core is `netaudit.py`; it is
joined by focused modules for the security/endpoint/advanced audit layers, the
IDS/IPS engine, firewall adapters, the read-only agent, and the web dashboard.
Scans a network, identifies what's open, flags common misconfigurations, and
reports findings by severity with a plain-language fix for each one.

**This is a detection/enumeration tool, not an exploitation tool.** It reports
what is reachable and misconfigured; it does not attempt to break into
anything. The one exception, `--check-default-creds`, tries a short fixed list of
five extremely common default credential pairs, **one attempt per pair per
service**, and stops as soon as the server stops answering normally (refused,
timed out, dropped, rate-limited) — it is not a brute forcer and never loops
through wordlists.

> **Only run this against networks and devices you own or are explicitly
> authorized to test.** Scanning other people's networks without permission is
> illegal in most jurisdictions. The tool asks for confirmation before running
> unless you pass `-y`.

## Installing (system-wide command)

```bash
git clone https://github.com/AMG-ir/netaudit.git && cd netaudit
sudo ./install.sh
```

This builds an isolated virtual environment under `/opt/netaudit` (so it never
touches your system Python packages) and symlinks the `netaudit` command into
`/usr/local/bin` (plus a `netaudit-web` command for the dashboard), the same way
a package-manager install gives you a command available from anywhere. After that:

```bash
netaudit --help
netaudit 192.168.1.0/24 --all
```

To remove it: `sudo ./uninstall.sh`.

### Debian and Debian-based systems: install the `.deb`

```bash
packaging/build-deb.sh                      # builds dist/netaudit_<version>_all.deb
sudo apt install ./dist/netaudit_*_all.deb  # apt pulls in python3 and the recommended tools
```

This is the package-manager-style install: `netaudit`, `netaudit-web` and `netaudit-agent`
land in `/usr/bin`, man pages are installed (`man netaudit`), and `apt remove
netaudit` / `apt purge netaudit` cleans up (purge also deletes root's dashboard
state in `/var/lib/netaudit`; per-user state under `~/.local/state/netaudit`
is never touched). To upgrade, install a newer `.deb` the same way. The
optional agent service is installed but **not** enabled: `sudo systemctl
enable --now netaudit-agent` (use `sudo systemctl edit netaudit-agent` to add
`--path` options). Set `DEB_MAINTAINER='Your Name <you@example.org>'` when
building if you publish the package. The build only needs `dpkg-deb`.

### Fedora / RHEL / CentOS / Rocky / AlmaLinux: install the `.rpm`

```bash
packaging/build-rpm.sh                       # builds dist/netaudit-<version>-1.noarch.rpm
sudo dnf install ./dist/netaudit-*.noarch.rpm  # dnf pulls in python3 and the recommended tools
```

Same layout as the `.deb`: `netaudit`, `netaudit-web` and `netaudit-agent`
land in `/usr/bin`, man pages are installed (`man netaudit`), and
`sudo dnf remove netaudit` stops and disables the optional agent unit and cleans
up the package's files. The RPM reuses the very same wrappers, man pages and
systemd unit as the `.deb` (single source of truth under `packaging/debian/`).

The build needs `rpmbuild` (`sudo dnf install rpm-build systemd-rpm-macros`) and
must run on a Fedora/RHEL-family system. RPM package names differ from Debian's,
and the spec already uses them: `iproute` (Debian `iproute2`), `iputils`
(`iputils-ping`), `samba-client` (`smbclient`) and `nfs-utils` (`nfs-common`,
for `showmount`). Unlike Debian, RPM has no separate *purge* step: `dnf remove`
leaves root's state in `/var/lib/netaudit` in place; delete it yourself with
`sudo rm -rf /var/lib/netaudit` only if you really want to. To upgrade, install
a newer `.rpm` the same way. The optional agent service is installed but **not**
enabled: `sudo systemctl enable --now netaudit-agent`.

> **RHEL 8 note:** RHEL 8 ships Python 3.6 as the system default, which is below the
> 3.9 this tool requires. Install a newer interpreter first
> (`sudo dnf install python39`, or `python3.11`/`python3.12` from AppStream) and ensure
> `python3` resolves to it before installing. RHEL 9 and current Fedora are fine as-is.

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

## macOS

NetAudit runs on macOS from source (it is Python 3.9+ and macOS is BSD-derived). There
are no `.deb`/`.rpm` packages for macOS; use the venv/run-from-source path above.

```bash
python3 -m venv venv && source venv/bin/activate
pip install .            # add [pdf] for --pdf, [ids] for capture
python3 netaudit.py 192.168.1.0/24 --all
```

Support on macOS (best-effort; validate on your own Mac):

| Feature | macOS | Notes |
|---|---|---|
| Network scan, ports, banners, TLS, OS/TTL, ARP/MAC | supported | uses BSD `ping`/`arp`/`ifconfig` paths |
| Endpoint audit (listeners, processes) | supported | uses `lsof` and `ps -axo` |
| Endpoint services / startup persistence | supported | uses `launchctl list` + `/Library/Launch*` plists |
| Local network audit (DNS/DHCP) | supported | DNS from `scutil --dns`, DHCP from `ipconfig getpacket` |
| File signature check | supported | uses `codesign` (signature presence/authority, not notarization) |
| Dashboard web UI | supported | same as Linux |
| IDS packet capture | needs setup | requires Scapy + BPF (root / ChmodBPF); experimental |
| Firewall enforcement | not supported | no `pf`/`ipfw` backend yet; NetAudit reports `unsupported-platform` |
| Scheduled cron install / `.deb`/`.rpm` | not applicable | Linux-only |

## MAC vendor lookup (full OUI coverage)

`--mac-lookup` shows each host's vendor from its MAC prefix. A curated OUI table is
embedded (Apple, Cisco, Huawei, Samsung, TP-Link, Ubiquiti, MikroTik, Hikvision, Dahua,
DJI, Raspberry Pi, Intel, Google, VMware, Xiaomi, ...). The full IEEE registry has tens
of thousands of prefixes and is **not** embedded, but you can get complete coverage
offline by pointing NetAudit at IEEE's `oui.txt`:

```bash
# Download the IEEE registry once, then export its path (no network at scan time)
curl -o ~/.netaudit/oui.txt https://standards-oui.ieee.org/oui.txt
export NETAUDIT_OUI_FILE=~/.netaudit/oui.txt   # optional; also auto-loaded from
                                               # ~/.netaudit/oui.txt or /usr/share/netaudit/oui.txt
netaudit 192.168.1.0/24 --mac-lookup
```

Both IEEE line formats (`00-00-0C (hex) ...` and `00000C (base 16) ...`) are parsed;
embedded entries are never overwritten. Unknown prefixes show as `Unknown`.

## Quick start

```bash
# Auto-detect your own subnet and run a default scan
netaudit

# Scan a specific network, full port range, with shares/creds/PDF
netaudit 192.168.1.0/24 --ports all --check-shares \
    --check-default-creds --pdf -o report.json

# Or turn on everything compatible at once (slower, thorough)
netaudit 192.168.1.0/24 --all

 # Deep CI-friendly scan with machine-readable reports
 netaudit 192.168.1.0/24 --profile deep --csv --sarif --min-severity HIGH

# Safe white-hat network audit with change indicators
netaudit 192.168.1.0/24 --audit --history --all

# Read-only local endpoint inventory
netaudit --endpoint-audit -o endpoint-report.json

# Read-only advanced local audit with file-integrity hashes
netaudit --advanced-audit --integrity-path ./app --integrity-path ./config \
    -o advanced-report.json

# Start the read-only endpoint baseline agent once
python3 agent_service.py --once --baseline agent-baseline.json

# Run periodic endpoint snapshots every five minutes
python3 agent_service.py --baseline agent-baseline.json --interval 300
```

`--audit`, `--endpoint-audit`, and `--advanced-audit` are detection-only modes.
They do not exploit services, brute-force credentials, execute discovered files,
modify services, or create persistence. A network scan can report indicators;
it cannot prove that a host is free of a memory-only or endpoint backdoor.

## Web monitor

Run the local dashboard with:

```bash
python3 web_monitor.py --set-password
python3 web_monitor.py --host 127.0.0.1 --port 8765
```

The first command asks for the password twice without displaying it. If no
auth file exists yet, the server instead bootstraps a random temporary
password on first startup and prints it to the console once - use that to log
in, and you will be required to change it before doing anything else (this is
enforced server-side, not just a reminder). The password is stored as
a salted PBKDF2-HMAC-SHA256 digest
in the local, ignored `.netaudit_web_auth.json` file inside the dashboard's
state directory (see below). Then open
`http://127.0.0.1:8765` and sign in. Sessions use an HttpOnly cookie and expire
after eight hours. To make it reachable on a
trusted LAN, bind explicitly with `--host 0.0.0.0`; use HTTPS through a
reverse proxy before exposing it beyond a trusted network.

The dashboard supports live progress and activity logs, scan cancellation,
host/service drill-down, finding filters, persistent local SQLite scan history, and
downloads in JSON, CSV, SARIF, PDF, and HTML Map formats.
Its tool menu separates Network Scan, White-Hat Audit, read-only Endpoint Audit,
Advanced Audit/File Integrity, and Reports. Endpoint/Advanced Audit runs through
the authenticated `/api/endpoint-audit` route and never modifies the local host;
the network scan accepts `audit: true` to attach safe audit indicators.

The IDS/IPS menu exposes persisted alerts and reviewed rules through the
authenticated `/api/ids/alerts` and `/api/ids/rules` endpoints. The default IDS
mode is detection-only. Firewall enforcement is never enabled implicitly.
The interface can be switched between Persian and English from the language
selector, with the choice saved in the browser.

The monitor runs scans through a queue, so multiple submitted jobs are kept
and processed safely one at a time. Each completed report includes a weighted
risk score/level, per-host risk, discovery evidence, UDP state, and history
changes. Optional alerts can be enabled before starting the server with
`NETAUDIT_WEBHOOK_URL` for a JSON webhook, or with
`NETAUDIT_TELEGRAM_TOKEN` plus `NETAUDIT_TELEGRAM_CHAT_ID` for Telegram.

Dashboard security and operation notes:

- Every scan, report, history, export, and cancellation API requires login.
- The login session is stored in an `HttpOnly`, `SameSite=Strict` cookie and expires
  after eight hours. The cookie also gets the `Secure` attribute automatically when
  the server runs HTTPS itself (`--certfile`/`--keyfile`); add `--secure-cookies` when
  HTTPS is terminated by a reverse proxy in front of it.
- The scan API only accepts the documented scan options and rejects anything else
  (for example `history_file` or `auto_install_tools`), and `max_hosts` cannot be
  set to 0 to remove the host cap.
- API requests never choose file paths. The agent baseline is a plain file name
  (default `netaudit-agent-baseline.json`) stored in the private `web-data/`
  directory next to `web_monitor.py`, and the advisory cache location is fixed.
  Upgrading: a baseline created by an older version in the program folder is not
  picked up - copy it into `web-data/` if you want to keep it.
- File-integrity hashing from the dashboard is **off by default**. Start the server
  with `--integrity-root DIR` (repeatable, or `NETAUDIT_INTEGRITY_ROOTS` separated by
  the OS path separator) to allow specific directories; anything outside them,
  including symlinks that point out, is refused.
- The page is served with a per-response CSP nonce and no `'unsafe-inline'` for
  scripts, so injected inline script cannot run (styles still allow inline).
- The password is never stored in the repository. `python3 web_monitor.py
  --set-password` can configure it from the terminal, and the authenticated
  dashboard can replace the temporary first-run password.
- A missing auth file is initialized with a random temporary password (shown
  once in the console at first startup) and a mandatory password-change flag
  that the server actually enforces - a session can't reach any other route
  until the password is changed. Do not expose the dashboard to a network
  before replacing it.
- Failed logins are rate-limited per client address, and oversized/malformed
  scan requests are rejected before a job starts.
- API and dashboard responses include defensive security headers such as
  `X-Content-Type-Options`, `X-Frame-Options`, CSP, and `Cache-Control`.
- Scan history is stored in `web_history.sqlite3` with a one-time migration
  path from the older `web_history.json` format; generated files are ignored by Git.
- **State directory.** The password record, scan history, IDS database and the
  private `web-data/` folder live in one directory. Running from a writable
  source checkout keeps them next to the code, as before. After a system install
  (`install.sh`, where the code sits in a root-owned virtualenv) they go to
  `~/.local/state/netaudit` for a normal user (`$XDG_STATE_HOME` is honoured),
  `/var/lib/netaudit` for root, or `%LOCALAPPDATA%\netaudit` on Windows, so
  `netaudit-web` works without `sudo`. Set `NETAUDIT_STATE_DIR` to choose another
  location. Note that the root user and a normal user therefore have separate
  passwords and histories. The directory in use is printed at startup.
- **Connection timeouts.** Idle or half-open connections (including a stalled
  TLS handshake) are dropped after 15 s / 10 s, and with `--certfile` the TLS
  handshake runs in the per-connection thread, so one stuck client cannot block
  the others. Scans run in a background worker and are not affected.
- Use `127.0.0.1` for local access. If using `0.0.0.0`, keep the service on a
  trusted network and put HTTPS/reverse-proxy protection in front of it for
  any wider exposure.

For the web server's command-line help:

```bash
python3 web_monitor.py --help
```

## What it does

1. **Discovery** — layered host discovery using TCP probes, optional ICMP,
   and local ARP neighbor evidence; explicit IPv4 and IPv6 targets are supported.
2. **Port scan** — family-neutral TCP connect scan (`--ports common|all|1-1024|22,80,443`),
   plus IPv4/IPv6-aware UDP scanning for common services (`--udp`). UDP
   results include open/closed/filtered state, confidence, correlation checks,
   and protocol evidence because silence cannot distinguish a filtered port
   from a service that ignores the probe.
3. **Analysis** — protocol-aware service fingerprinting with evidence, method,
   product/version extraction where available, banners, TLS/cert checks (any port, not just 443), HTTP
   security headers, anonymous FTP, open Redis, SMB/NFS share enumeration,
   known-weak software versions, suspicious/backdoor-associated ports,
   IoT/camera/printer/ICS ports, UPnP/SSDP exposure, MAC vendor lookup, rough
   OS fingerprint (TTL heuristic). Selected services such as Redis and
   Memcached receive a harmless protocol-specific confirmation probe, and
   matching signatures raise confidence above port-number guesses.
4. **Report** — console output grouped by severity, optional JSON, PDF
   (`--pdf`), and an HTML host overview (`--map`).
5. **Safe white-hat audit** — `--audit` adds evidence-based indicators for
   backdoor-associated ports, exposed management services, newly observed
   services, and skipped-discovery coverage gaps. The audit never contradicts the
   scanner: for a port the scanner already reported on, the scanner's finding is
   the only one in the report. `--ignore` applies to audit findings too, and the
   target scope is checked before scanning starts.
6. **Read-only endpoint audit** — `--endpoint-audit` inventories local
   listeners, processes, services, scheduled tasks and platform persistence
   records on Windows or Linux.
7. **Advanced audit primitives** — `--advanced-audit` can hash explicitly
   selected files/directories, compare file baselines, match service versions
   against a caller-supplied local advisory JSON file, and analyze supplied
   DNS/ARP/DHCP observations. The advisory source is never downloaded
   implicitly.
8. **IDS/IPS core** — normalized events can be correlated for port sweeps,
   connection bursts, periodic beaconing, authentication bursts, suspicious
   ports, and DNS tunneling indicators. Alerts include risk score, confidence,
   evidence, action, and a review status. Duplicate alerts are suppressed.
9. **Optional packet capture** — `packet_capture.py` can use Scapy with
   Npcap/libpcap when explicitly started. Capture is not silently enabled at
   application startup.
10. **Firewall adapters** — Windows Firewall and Linux nftables command plans
    are available through a dry-run-first adapter. Temporary blocking requires
    explicit enforcement and administrator/root permission.

## Notable flags

| Flag | What it does |
|---|---|
| `-p/--ports` | `common` (~130 ports), `all` (1–65535), or a custom list/range |
| `--udp` | Also probe common UDP services |
| `--discovery MODE` | `tcp`, `hybrid` (TCP+ICMP), or `thorough` (TCP+ICMP+ARP) host discovery |
| `--color MODE` | Terminal colors: `auto`, `always`, or `never` |
| `--retries N` | Retry timed-out TCP/UDP probes (0–3, default: 1) |
| `--check-shares` | Enumerate SMB/NFS/FTP shares reachable without credentials |
| `--check-default-creds` | Try a few default creds once each (HTTP Basic Auth, FTP) |
| `--mac-lookup` / `--fingerprint-os` | MAC+vendor / rough OS guess (local link only) |
| `--history` | Diff this scan against the last run of the *same* target scope |
| `--ignore PORT,IP:PORT,...` | Suppress findings you've already reviewed |
| `--pdf` / `--map` | Human-friendly PDF report / HTML host overview |
| `--csv` | Flat findings report for spreadsheets and pipelines |
| `--sarif` | SARIF 2.1.0 report for GitHub Code Scanning and CI |
| `--min-severity LEVEL` | Include only findings at or above a severity |
| `--profile quick|standard|deep` | Preset scan depth and protocol checks |
| `--telegram-token` / `--telegram-chat-id` | Send a scan summary to Telegram |
| `--install-cron 'SCHEDULE'` | Install a crontab entry to re-run this exact scan |
| `--config file.json` | Load defaults from JSON (strict allowlist — see below) |
| `-q/--quiet` | Suppress console output, for scripted/cron use |
| `--max-hosts N` | Safety cap on how many addresses a scan can expand to (default 4096) |
| `--audit` | Add safe white-hat network indicators and anomaly evidence |
| `--endpoint-audit` | Collect read-only local listeners, processes, services and persistence evidence |
| `--advanced-audit` | Run the local read-only agent report with optional integrity/advisory checks |
| `--integrity-path PATH` | Hash a file or directory for `--advanced-audit`; repeatable |
| `--advisories JSON` | Use a local, caller-supplied product/version advisory list |

### Endpoint Agent

The agent is a read-only collector. It stores a bounded JSON baseline and
compares listeners, processes, services, scheduled tasks, persistence records,
and selected file hashes between snapshots.

```bash
python3 agent_service.py --once --baseline agent-baseline.json
python3 agent_service.py --baseline agent-baseline.json --interval 300 \
    --path /etc --path /opt/myapp
```

The baseline file is written with owner-only permissions (`0600`; on Windows
protect the folder with ACLs). Process command lines often contain passwords and
tokens, so by default only the PID, owner and command name are recorded. Pass
`--include-process-args` to also record command lines; common secret patterns
(`--password=...`, `TOKEN=...`, `user:pass@` URLs, Bearer tokens) are redacted on a
best-effort basis, which cannot catch every convention.

Each run is compared with the previous one by *what is running*, not by raw
listings: PIDs, memory use, scheduled-task next-run times and kernel `kworker/...`
thread names are ignored, so an unchanged machine reports `Stable`. The verdict has
**three tiers**, chosen by the *severity* of what changed rather than by whether
anything changed at all (a live OS churns constantly, so this avoids crying wolf):
- **`Suspicious`** - high-signal events: a newly *listening* socket (new network
  exposure), a new startup / scheduled-task entry (a persistence mechanism), a new
  service, or an integrity-relevant file added/changed.
- **`Review`** - low-signal churn that is typically routine: process add/remove, a
  service state flip or removal, a listener/service/task being *removed*, or a file
  removed. These are still fully listed under `endpoint_changes` - nothing is hidden,
  it is simply not escalated to `Suspicious`.
- **`Stable`** - nothing changed.

If the inventory is incomplete (for example no `ss`/`netstat` installed), the result is
still `Stable` but with `MEDIUM` confidence and a note saying what was missed.
At most 5000 files are hashed per snapshot, in sorted order; when a `--path` tree
is larger the snapshot still completes, stops at the limit and records a warning
(`file_scan.truncated`), so narrow `--path` to what matters. A failed cycle in
daemon mode is logged to stderr and retried on the next interval.

Linux systemd and Windows Scheduled Task installation templates are in
`deploy/`. Installation is explicit; the repository never silently installs a
persistent service.

### IDS/IPS operation

> **Status: prototype / experimental.** The IDS pipeline (capture → engine →
> storage → dashboard) is wired and tested, but detection is port- and
> metadata-heuristic based, not a tuned production ruleset, and packet capture
> needs Scapy plus raw-socket privileges. Treat alerts as leads to review, not
> verdicts. `enforce`/`temporary-block` are best-effort: the nftables rule is
> inserted before `ct state established accept`, but blocking an already-open
> flow, IPv6 paths, and your own gateway/DNS/management IPs are **not** fully
> handled — keep an allowlist and stay on Detect until you have validated it.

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

### CVE / advisory matching

> **Status: prototype / experimental.** `cve_database.py` fetches OSV data and
> normalizes it into matchable advisories; `advanced_audit.match_cve_advisories`
> compares them to detected services. The **scan path is now wired end to end**: a
> network scan feeds its *versioned* banner results (`advanced_audit.services_from_scan`)
> into the VMC (`vuln_center.ingest_scan`) and matches them against the OSV cache, so
> with a populated cache (`/api/cve/update` or `--advisories`) this does produce real
> matches. It stays experimental because of three honest caveats: (a) a service with **no
> detected version** never matches - port-derived listeners and the read-only agent
> inventory carry no version, so only banner-versioned services can match; (b) a version
> read from a network banner is not necessarily the installed package version (a distro
> may have backported a fix), so treat a match as a lead, not proof; (c) matching only
> works for products already present in the populated OSV cache.

Run `netaudit --help` for the full categorized list, with examples and exit codes.

## Exit codes

For use in cron/CI/monitoring, where you want to branch on the result instead
of always getting exit `0`:

| Code | Meaning |
|---|---|
| `0` | Ran fine, no HIGH or CRITICAL finding (MEDIUM/LOW/INFO also exit `0`) |
| `1` | A usage/runtime error (bad `--ports` value, can't read config, etc.) |
| `2` | At least one CRITICAL finding |
| `3` | At least one HIGH finding (no CRITICAL) |

## Project layout

```
netaudit.py      network scanning, analysis, reporting, CLI
security_audit.py safe network audit indicators and bounded scope checks
endpoint_audit.py read-only Windows/Linux endpoint inventory
advanced_audit.py file integrity, baseline, advisory and DNS/ARP/DHCP analysis
agent_service.py persistent read-only endpoint baseline agent
ids_engine.py correlation, scoring, suppression and safe action engine
ids_agent.py capture-to-engine-to-SQLite integration
ids_storage.py SQLite alerts and reviewed rules
packet_capture.py optional Scapy/Npcap/libpcap event adapter
ids_signatures.py bounded protocol indicators
firewall_adapters.py dry-run-first Windows/nftables adapter
cve_database.py explicit OSV advisory cache with provenance
signature_audit.py read-only Windows Authenticode checks
local_network_audit.py local DNS/ARP/DHCP evidence collector
traffic_monitor.py   read-only live interface/connection counters (bytes/packets per second)
vuln_center.py       Vulnerability Management Center facade (assets/match/history/remediation/risk)
vuln_assets.py       asset inventory from scans/agent
vuln_match.py        advisory/CVE matching against detected versions
vuln_history.py      vulnerability history + first/last-seen tracking
vuln_remediation.py  remediation lifecycle (open/acknowledged/fixed/reopened/accepted)
vuln_risk.py         weighted, saturating risk prioritization
web_monitor.py   local web dashboard and scan API
netaudit_web.py  thin console-script wrapper for the dashboard
web/             dashboard frontend
pyproject.toml   packaging metadata (console scripts: netaudit, netaudit-web, netaudit-agent)
install.sh       sudo installer AND updater: isolated venv under /opt/netaudit + /usr/local/bin symlink
update.sh        convenience wrapper: git pull + sudo ./install.sh in one command
uninstall.sh     removes what install.sh set up
packaging/       build-deb.sh + build-rpm.sh + debian/ and rpm/ files for building the .deb and .rpm packages
README.md        this file
```

### Versioning

The version lives in **two** places today: `VERSION` in `netaudit.py` (reported by
`--version`) and `version` in `pyproject.toml` (used by the `.deb`/`.rpm` build
scripts). A regression test asserts they are equal, but they must still be bumped
**together** on every release. (Making `pyproject.toml` read `VERSION` dynamically is a
possible future simplification; it is not done yet because the build scripts parse the
`pyproject.toml` value directly.)

## Architecture

The network scanner remains in `netaudit.py`; the growing audit functionality
is split into `security_audit.py`, `endpoint_audit.py`, and `advanced_audit.py`.
A custom argparse HelpFormatter groups flags into categories (target selection,
scanning, detection checks, reporting, automation, convenience, safety) for
`--help`.

Findings are plain dicts (`severity`, `port`, `title`, `fix`) collected per
host and passed through a single `add()` closure in `analyze_host()`. Shares,
MAC/vendor, and OS guesses are attached to the per-host dict alongside
`services` and `findings`.

## Known limitations

- **IPv6 coverage is supported for target expansion and TCP/UDP probing**, but
  some operating-system evidence such as ARP/MAC lookup remains platform and
  local-link dependent.
- **Multi-interface auto-detection is Linux-only** (via `ip addr`). On
  macOS/Windows, auto-detection falls back to a single best-guess IP/subnet,
  which can occasionally be wrong if multiple interfaces (e.g. a VPN) are up
  at once — pass the target explicitly to avoid ambiguity on those platforms.
- **macOS support is best-effort and not lab-validated.** The core scanner and the
  read-only collectors use documented BSD/macOS tools (`lsof`, `launchctl`, `scutil`,
  `codesign`, `ifconfig`) and are unit-tested with mocked output, but have not been run
  against a real Mac by the maintainers; validate on your own machine. Firewall
  enforcement has no macOS backend (NetAudit reports `unsupported-platform`).
- **MAC/vendor lookup and OS fingerprinting are heuristics**, not
  confirmations — ARP only works on the same local link, and TTL-based OS
  guessing is explicitly labeled low-confidence in the output.
- **UDP results carry an explicit confidence label** — a reply to a
  protocol-specific probe is high confidence; a reply to the generic
  fallback probe is labeled low confidence and should be verified manually.
- **The embedded OUI vendor table and version/CVE lists are small and
  static** — not a live feed, not exhaustive. Treat "known-weak version"
  findings as a prompt to check further, not a confirmed CVE match.
- **Automated regression coverage exists in `tests/test_netaudit.py`.** It
  covers parsing, discovery, TCP/UDP behavior, service detection, reports,
  history, Web Monitor validation, safe audit indicators, endpoint parsing,
  file baselines, advisory matching, and DNS/ARP anomaly analysis. External
  tools and real third-party services still need environment-specific tests.
- **The advanced agent is currently a read-only collector and analysis core.**
  Persistent scheduling, live packet capture, signed-binary reputation, and a
  continuously refreshed CVE feed require explicit deployment choices and are
  not silently enabled.
- **`--check-shares` and `--pdf` depend on external tools** (`smbclient`,
  `showmount`/nfs-common, `reportlab`) that aren't always installed;
  `--auto-install-tools` can install them but needs sudo/pip and will modify
  your system environment (see the flag's `--help` text for the venv caveat
  around `reportlab`).
- **Tested on Linux; Windows and macOS are not CI-verified.** The automated
  suite runs on Linux (GitHub Actions). Windows/macOS code paths (netstat/tasklist,
  `sc.exe`, route print, scheduled tasks) are exercised only by unit tests with
  mocked output, not against a live host, so treat them as best-effort there.
- **TCP scanning is a connect scan only** — it completes a full TCP handshake.
  There is no SYN/half-open scanning, so results reflect what the OS stack can
  actually connect to and are slower/noisier than a privileged SYN scan.
- **The endpoint agent compares processes and tasks by instance count**, so a
  second copy of the same program IS reported (`changed_count`); a process that
  restarts without changing identity still may not register, because restarts keep
  the same stable identity by design (that is what stops every sshd restart from
  looking suspicious).
- **Agent integrity risk is cycle-to-cycle.** The host-integrity baseline rolls
  forward on every snapshot, so the reported risk score measures how severe
  *recent* change is, not cumulative drift from the first-ever baseline. Pin a
  known-good baseline manually (copy the JSON) if you want Tripwire-style drift
  from a fixed point.
- **IDS/IPS and CVE/advisory matching are experimental** (see those sections):
  IDS detection is port/metadata heuristic and is kept on Detect by default; the
  CVE path needs a versioned inventory to produce matches.
- **Packet capture privacy:** when IDS capture is enabled, up to 512 bytes of raw
  payload is attached to events **only** for the few ports that have a signature
  rule (SSH/HTTP/DNS/SMB/RDP), and events are held in a bounded in-RAM buffer.
  Capture is never enabled implicitly and requires Scapy plus raw-socket
  privileges.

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

## Support

If NetAudit has been useful to you, you can support its development on the
**TRON** network (accepts TRX and any TRC20 token, e.g. USDT-TRC20):

```text
THrWywcTi1dgrddh3gx95qMf3oFikMjhE5
```

This is entirely optional — NetAudit is free and open source under its license
regardless of sponsorship.
