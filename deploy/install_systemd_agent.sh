#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
BASELINE_PATH="${BASELINE_PATH:-$ROOT_DIR/netaudit-agent-baseline.json}"
INTERVAL="${INTERVAL:-300}"
# Optional: run the agent as an unprivileged user instead of root. A host-integrity
# agent normally needs broad read access (so it can hash the filesystem), which is why
# root is the default here - but if you only watch a specific set of paths, set
# AGENT_USER to a dedicated account to shrink the blast radius.
AGENT_USER="${AGENT_USER:-}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root to install the system service." >&2
  exit 1
fi

# Validate INTERVAL: systemd restarts a crashing unit forever, so a non-numeric or
# tiny value (INTERVAL=5) drops the service into a tight crash loop. Require an
# integer of at least 10 seconds.
if [[ ! "$INTERVAL" =~ ^[0-9]+$ ]] || (( INTERVAL < 10 )); then
  echo "INTERVAL must be an integer number of seconds >= 10 (got: '$INTERVAL')." >&2
  exit 1
fi

if [[ -f /usr/lib/systemd/system/netaudit-agent.service ]]; then
  echo "NOTE: a netaudit-agent.service is already shipped by the .deb package in" >&2
  echo "      /usr/lib/systemd/system. This /etc copy will override it." >&2
fi

# systemd splits ExecStart on whitespace, so every path must be quoted or a
# ROOT_DIR / BASELINE_PATH containing a space breaks the unit.
USER_LINE=""
if [[ -n "$AGENT_USER" ]]; then
  USER_LINE="User=$AGENT_USER"
fi
cat > /etc/systemd/system/netaudit-agent.service <<EOF
[Unit]
Description=NetAudit read-only endpoint agent
After=network-online.target

[Service]
Type=simple
${USER_LINE}
WorkingDirectory=$ROOT_DIR
ExecStart="$PYTHON_BIN" "$ROOT_DIR/agent_service.py" --baseline "$BASELINE_PATH" --interval "$INTERVAL"
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths="$(dirname "$BASELINE_PATH")"

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now netaudit-agent.service
echo "Installed netaudit-agent.service"
