"""Persistent, read-only NetAudit endpoint agent.

The agent collects local inventory on a schedule and stores a bounded JSON
baseline. It never executes discovered files, modifies services, or changes
network configuration. Installation as a native Windows service/systemd unit
is intentionally separate from this safe collector.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import advanced_audit
import endpoint_audit


STOP = threading.Event()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_baseline(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def save_baseline(path, baseline):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    payload = json.dumps(baseline, indent=2, ensure_ascii=False)
    # The baseline describes everything running on the machine, so it is only
    # readable by its owner. The mode is applied at creation (no window where the
    # file is world-readable) and again in case an older .tmp file already existed.
    descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(payload)
    try:
        os.chmod(str(temporary), 0o600)
    except OSError:
        pass  # not supported on every platform/filesystem
    temporary.replace(destination)


def snapshot(paths=None, include_process_args=False):
    endpoint = endpoint_audit.audit_local_endpoint(include_args=include_process_args)
    files = advanced_audit.snapshot_files(paths or []) if paths else []
    return {"created": utc_now(), "endpoint": endpoint, "files": files}


def analyze_change(previous, current):
    previous = previous or {}
    current = current or {}
    changes = advanced_audit.compare_baseline(
        {"listeners": previous.get("endpoint", {}).get("snapshot", {}).get("listeners", []),
         "processes": previous.get("endpoint", {}).get("snapshot", {}).get("processes", []),
         "services": previous.get("endpoint", {}).get("snapshot", {}).get("services", []),
         "startup": previous.get("endpoint", {}).get("snapshot", {}).get("startup", []),
         "scheduled_tasks": previous.get("endpoint", {}).get("snapshot", {}).get("scheduled_tasks", [])},
        {"listeners": current.get("endpoint", {}).get("snapshot", {}).get("listeners", []),
         "processes": current.get("endpoint", {}).get("snapshot", {}).get("processes", []),
         "services": current.get("endpoint", {}).get("snapshot", {}).get("services", []),
         "startup": current.get("endpoint", {}).get("snapshot", {}).get("startup", []),
         "scheduled_tasks": current.get("endpoint", {}).get("snapshot", {}).get("scheduled_tasks", [])},
    )
    file_diff = advanced_audit.compare_file_baseline(previous.get("files", []), current.get("files", []))
    suspicious = bool(changes or file_diff["added"] or file_diff["changed"] or current.get("endpoint", {}).get("findings"))
    return {"detected_at": utc_now(), "status": "Suspicious" if suspicious else "Stable",
            "confidence": "MEDIUM" if suspicious else "HIGH", "endpoint_changes": changes,
            "file_changes": file_diff, "indicators": current.get("endpoint", {}).get("findings", [])}


def run_once(baseline_path, paths=None, include_process_args=False):
    baseline = load_baseline(baseline_path)
    current = snapshot(paths, include_process_args)
    current["comparison"] = analyze_change(baseline.get("last_snapshot"), current) if baseline.get("last_snapshot") else {
        "detected_at": utc_now(), "status": "Needs Review", "confidence": "LOW",
        "endpoint_changes": {}, "file_changes": {"added": [], "removed": [], "changed": []},
        "indicators": ["No previous baseline exists; this is the initial snapshot."]}
    baseline["schema"] = 1
    baseline["updated"] = utc_now()
    baseline["last_snapshot"] = current
    save_baseline(baseline_path, baseline)
    return current


def run_daemon(baseline_path, interval, paths=None, include_process_args=False):
    def stop(*_args):
        STOP.set()
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while not STOP.is_set():
        run_once(baseline_path, paths, include_process_args)
        STOP.wait(interval)


def main():
    parser = argparse.ArgumentParser(description="NetAudit read-only endpoint agent")
    parser.add_argument("--baseline", default="netaudit-agent-baseline.json")
    parser.add_argument("--interval", type=int, default=300, help="seconds between snapshots")
    parser.add_argument("--path", action="append", default=[], help="file/directory to include in integrity baseline")
    parser.add_argument("--once", action="store_true", help="collect one snapshot and exit")
    parser.add_argument("--include-process-args", action="store_true",
                        help="also record process command lines (secrets are redacted on a best-effort basis; "
                             "off by default because command lines often contain passwords and tokens)")
    args = parser.parse_args()
    if args.interval < 10:
        parser.error("--interval must be at least 10 seconds")
    result = run_once(args.baseline, args.path, args.include_process_args)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not args.once:
        run_daemon(args.baseline, args.interval, args.path, args.include_process_args)


if __name__ == "__main__":
    main()
