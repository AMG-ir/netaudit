#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
BASELINE_PATH="${BASELINE_PATH:-$ROOT_DIR/netaudit-agent-baseline.json}"
INTERVAL="${INTERVAL:-300}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root to install the system service." >&2
  exit 1
fi

if [[ -f /usr/lib/systemd/system/netaudit-agent.service ]]; then
  echo "NOTE: a netaudit-agent.service is already shipped by the .deb package in" >&2
  echo "      /usr/lib/systemd/system. This /etc copy will override it." >&2
fi

# systemd splits ExecStart on whitespace, so every path must be quoted or a
# ROOT_DIR / BASELINE_PATH containing a space breaks the unit.
cat > /etc/systemd/system/netaudit-agent.service <<EOF
[Unit]
Description=NetAudit read-only endpoint agent
After=network-online.target

[Service]
Type=simple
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
