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
import sys
import tempfile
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


def read_baseline(path):
    """Return ("missing"|"ok"|"corrupt", data). Lets the caller distinguish "no
    baseline yet" from "baseline exists but is unreadable" - the latter must not be
    silently overwritten, since a tampering attacker wins by getting us to replace the
    evidence with a fresh snapshot."""
    target = Path(path)
    if not target.exists():
        return "missing", {}
    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "corrupt", {}
    return ("ok", value) if isinstance(value, dict) else ("corrupt", {})


def quarantine_baseline(path):
    """Move a corrupt baseline aside (preserving its bytes) instead of overwriting it."""
    target = Path(path)
    stamp = int(time.time())
    for attempt in range(100):
        candidate = target.with_name(f"{target.name}.corrupt-{stamp}-{attempt}")
        try:
            target.replace(candidate)
            return str(candidate)
        except FileNotFoundError:
            return None
        except OSError:
            continue
    return None


def save_baseline(path, baseline):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(baseline, indent=2, ensure_ascii=False)
    # The baseline describes everything running on the machine, so it is only
    # readable by its owner. The mode is applied at creation (no window where the
    # file is world-readable).
    # NOTE: on Windows os.open's mode and os.chmod do NOT set an ACL - the file
    # inherits its directory's permissions there; protect the parent directory.
    #
    # Use a UNIQUE temp name via mkstemp: it creates the file atomically with O_EXCL and
    # 0600, never following a pre-existing symlink, and we write through the returned fd.
    # That closes the TOCTOU/symlink-privilege-escalation a fixed "<name>.tmp" + O_TRUNC
    # would allow for a root-run agent. No separate O_NOFOLLOW flag is needed (or used).
    descriptor, temp_name = tempfile.mkstemp(dir=str(destination.parent),
                                             prefix=destination.name + ".", suffix=".tmp")
    try:
        os.chmod(temp_name, 0o600)  # mkstemp is 0600 already; belt-and-braces
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(temp_name, str(destination))
    except BaseException:
        # Never leave a half-written temp file behind on failure.
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def snapshot(paths=None, include_process_args=False):
    endpoint = endpoint_audit.audit_local_endpoint(include_args=include_process_args)
    result = {"created": utc_now(), "endpoint": endpoint, "files": []}
    if paths:
        scan_info = {}
        result["files"] = advanced_audit.snapshot_files(paths, info=scan_info)
        result["file_scan"] = scan_info
        if scan_info.get("truncated"):
            endpoint.setdefault("snapshot", {}).setdefault("collection_warnings", []).append(
                f"File-integrity scan stopped after {scan_info['max_files']} files; the remaining "
                "files were not hashed. Narrow the --path list to cover what matters.")
    return result


def analyze_change(previous, current):
    previous = previous or {}
    current = current or {}
    old = previous.get("endpoint", {}).get("snapshot", {})
    new = current.get("endpoint", {}).get("snapshot", {})
    stable_keys = ("services", "startup")
    changes = advanced_audit.compare_baseline({key: old.get(key, []) for key in stable_keys},
                                              {key: new.get(key, []) for key in stable_keys})
    # Listeners are compared by address:port, not the raw dict: the PID changes on
    # every service restart, which previously made a plain redis/sshd restart look
    # like a suspicious change.
    listener_diff = advanced_audit.compare_identity_sets(old.get("listeners"),
                                                          new.get("listeners"),
                                                          advanced_audit.listener_identity)
    if listener_diff:
        changes["listeners"] = listener_diff
    notes = []
    # Process and scheduled-task listings contain values that change on every
    # snapshot (PID, memory use, next run time), so comparing them line by line
    # reported a change every single time. Compare what is running, not how.
    for key, identity in (("processes", advanced_audit.process_identity),
                          ("scheduled_tasks", advanced_audit.task_identity)):
        if key == "processes" and old.get("process_arguments") != new.get("process_arguments"):
            notes.append("Process list not compared: command-line collection changed since the previous snapshot.")
            continue
        difference = advanced_audit.compare_identity_sets(old.get(key), new.get(key), identity)
        if difference:
            changes[key] = difference
    file_diff = advanced_audit.compare_file_baseline(previous.get("files", []), current.get("files", []))
    findings = current.get("endpoint", {}).get("findings", [])
    # "Inventory incomplete" notes describe what the agent could not see (for example
    # no ss/netstat installed); they are not evidence of a threat. Counting them made
    # such hosts report "Suspicious" on every run. They still appear under
    # "indicators", and they lower the confidence of a Stable result.
    gaps = [item.get("evidence", "") for item in findings if item.get("category") == "coverage"]
    threats = [item for item in findings if item.get("category") != "coverage"]
    if gaps:
        notes.append("Inventory incomplete (" + "; ".join(gaps) + "): a Stable result only covers what could be collected.")
    suspicious = bool(changes or file_diff["added"] or file_diff["changed"] or threats)
    return {"detected_at": utc_now(), "status": "Suspicious" if suspicious else "Stable",
            "confidence": "HIGH" if not suspicious and not gaps else "MEDIUM", "endpoint_changes": changes,
            "file_changes": file_diff, "indicators": findings, "notes": notes}


def run_once(baseline_path, paths=None, include_process_args=False):
    status, baseline = read_baseline(baseline_path)
    quarantined = None
    if status == "corrupt":
        # Preserve the tampered/corrupt file; do not overwrite in place. Treat this
        # cycle as an initial snapshot but record the quarantine so the operator reviews it.
        quarantined = quarantine_baseline(baseline_path)
        baseline = {}
    current = snapshot(paths, include_process_args)
    current["comparison"] = analyze_change(baseline.get("last_snapshot"), current) if baseline.get("last_snapshot") else {
        "detected_at": utc_now(), "status": "Needs Review", "confidence": "LOW",
        "endpoint_changes": {}, "file_changes": {"added": [], "removed": [], "changed": []},
        "indicators": ["No previous baseline exists; this is the initial snapshot."]}
    if status == "corrupt":
        current["comparison"]["status"] = "Needs Review"
        current["comparison"]["indicators"].append(
            f"Previous baseline was unreadable/corrupt and was quarantined to {quarantined}; "
            "this cycle was treated as an initial snapshot. Review the quarantined file before "
            "trusting subsequent change detection.")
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
        # main() already captured (and printed) the first snapshot before calling
        # run_daemon. Waiting FIRST avoids two snapshots a few seconds apart on
        # startup; each loop then sleeps `interval`, then takes the next one.
        if STOP.wait(interval):
            break
        try:
            run_once(baseline_path, paths, include_process_args)
        except Exception as error:  # noqa: BLE001 - one bad cycle must not end monitoring
            print(f"[!] snapshot failed, will retry in {interval}s: {error}", file=sys.stderr, flush=True)


def main():
    import netaudit  # local import: reuse the single source of the version string
    parser = argparse.ArgumentParser(
        prog="netaudit-agent",
        description=(
            "NetAudit - read-only endpoint agent.\n\n"
            "WHAT IT DOES\n"
            "  Snapshots listening ports, processes and (optionally) file hashes\n"
            "  on this machine, compares them to a stored baseline, and reports\n"
            "  changes. It only reads; it never modifies the system.\n\n"
            "COMPARISON\n"
            "  Listeners match by address:port (a restart that only changes the PID\n"
            "  is not a change); processes match as an identity set; symlinks are\n"
            "  recorded, not hashed. A corrupt baseline is quarantined, not lost.\n\n"
            "QUICK START\n"
            "  netaudit-agent --once                 one snapshot, print, exit\n"
            "  netaudit-agent --path /etc --path /usr/bin   keep monitoring"
        ),
        epilog="Full docs: https://github.com/AMG-ir/netaudit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {netaudit.VERSION}",
                        help="show the version and exit")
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
