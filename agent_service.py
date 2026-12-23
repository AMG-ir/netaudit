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


def service_names(snapshot):
    """Normalize a raw service inventory into build_integrity_baseline's shape.

    The integrity baseline stores services as {"service": name}; feeding it raw
    sc/systemctl lines would embed the STATE in the identity, so a plain restart
    would look like one service removed and another added."""
    return [{"service": item["name"]} for item in endpoint_audit.normalize_services(snapshot)]


def analyze_change(previous, current):
    previous = previous or {}
    current = current or {}
    old = previous.get("endpoint", {}).get("snapshot", {})
    new = current.get("endpoint", {}).get("snapshot", {})
    changes = {}
    # Startup entries are either path/command strings (macOS) or {"type","target"}
    # dicts (Linux collect_unix_startup). Normalize to a comparable string first,
    # otherwise sorted()/set() on dicts raises TypeError and aborts the whole cycle.
    def _startup_key(item):
        if isinstance(item, dict):
            return "%s:%s" % (item.get("type", ""), item.get("target", ""))
        return str(item)
    old_startup = sorted(_startup_key(s) for s in old.get("startup", []))
    new_startup = sorted(_startup_key(s) for s in new.get("startup", []))
    if old_startup != new_startup:
        old_set, new_set = set(old_startup), set(new_startup)
        changes["startup"] = {"added": sorted(new_set - old_set), "removed": sorted(old_set - new_set)}
    # Services: diff by normalized {name,state} instead of raw line blobs. A service
    # appearing/disappearing/changing state is now reported as one precise finding per
    # service (module D's drift detector), where the old whole-list compare produced a
    # previous/current blob for any reorder or description change.
    service_diff = endpoint_audit.diff_services(endpoint_audit.normalize_services(new),
                                                endpoint_audit.normalize_services(old))
    if service_diff:
        changes["services"] = service_diff
    # Listeners are compared by address:port, not the raw dict: the PID changes on
    # every service restart, which previously made a plain redis/sshd restart look
    # like a suspicious change. (Address:port is unique per bind, so a set is enough.)
    listener_diff = advanced_audit.compare_identity_sets(old.get("listeners"),
                                                          new.get("listeners"),
                                                          advanced_audit.listener_identity)
    if listener_diff:
        changes["listeners"] = listener_diff
    notes = []
    # Process and scheduled-task listings contain values that change on every
    # snapshot (PID, memory use, next run time), so comparing them line by line
    # reported a change every single time. Compare what is running, not how - and
    # COUNT instances: a second copy of the same program is a change the old set
    # comparison could not see.
    for key, identity in (("processes", advanced_audit.process_identity),
                          ("scheduled_tasks", advanced_audit.task_identity)):
        if key == "processes" and old.get("process_arguments") != new.get("process_arguments"):
            notes.append("Process list not compared: command-line collection changed since the previous snapshot.")
            continue
        difference = advanced_audit.compare_identity_counts(old.get(key), new.get(key), identity)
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
    # Decide the status by the SEVERITY of what changed, not merely whether anything
    # changed. A live OS churns constantly (an updater service starting, svchost going
    # 72->73, a transient background-task host appearing); treating every such change as
    # "Suspicious" made the agent cry wolf on every run and buried the changes that
    # actually matter. High-signal events escalate to "Suspicious"; low-signal churn is
    # reported under a new "Review" tier - still fully visible in endpoint_changes, so
    # nothing is hidden, it just is not over-alarming.
    high_signal = False   # -> Suspicious
    low_signal = False    # -> Review
    listeners = changes.get("listeners", {})
    if listeners.get("added"):
        high_signal = True            # new network exposure
    if listeners.get("removed"):
        low_signal = True
    for key in ("startup", "scheduled_tasks"):
        block = changes.get(key, {})
        if block.get("added"):
            high_signal = True        # new persistence mechanism
        if block.get("removed") or block.get("changed_count"):
            low_signal = True
    for finding in changes.get("services", []):
        if finding.get("severity") in ("CRITICAL", "HIGH", "MEDIUM"):
            high_signal = True        # a new service appeared
        else:
            low_signal = True         # state flip / removal of an existing service
    if changes.get("processes"):
        low_signal = True             # process churn is near-constant on a live OS
    if file_diff.get("added") or file_diff.get("changed"):
        high_signal = True            # integrity-relevant file change
    if file_diff.get("removed"):
        low_signal = True
    for finding in threats:
        if finding.get("severity") in ("CRITICAL", "HIGH", "MEDIUM"):
            high_signal = True
        else:
            low_signal = True
    if high_signal:
        status = "Suspicious"
    elif low_signal:
        status = "Review"
        notes.append("Only low-signal churn observed (process/service state changes); "
                     "typically routine on a live OS - review if unexpected.")
    else:
        status = "Stable"
    return {"detected_at": utc_now(), "status": status,
            "confidence": "HIGH" if status == "Stable" and not gaps else "MEDIUM",
            "endpoint_changes": changes,
            "file_changes": file_diff, "indicators": findings, "notes": notes}


def run_once(baseline_path, paths=None, include_process_args=False, rebase=False):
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
    # Host Integrity Monitoring uses a TRUSTED baseline that does NOT silently roll
    # forward on drift. Previously the integrity baseline was overwritten every cycle,
    # so an unauthorized change was flagged once and then absorbed into the new baseline
    # - gone by the next run, exactly what an attacker wants. Now we verify against the
    # trusted baseline and keep it frozen on drift, so the same change keeps alerting
    # until the operator explicitly accepts it with --rebase-integrity.
    inner = current.get("endpoint", {}).get("snapshot", {})
    integrity_inputs = {"files": current.get("files", []), "services": service_names(inner),
                        "listeners": inner.get("listeners"), "tasks": inner.get("scheduled_tasks"),
                        "processes": inner.get("processes")}
    new_integrity = advanced_audit.build_integrity_baseline(**integrity_inputs)
    trusted = baseline.get("integrity")
    if rebase or not trusted:
        # First run, or the operator explicitly accepts the current state as trusted.
        current["integrity"] = {"status": "initial" if not trusted else "rebased"}
        baseline["integrity"] = new_integrity
    else:
        verdict = advanced_audit.verify_integrity(trusted, **integrity_inputs)
        risk = {"score": verdict["risk_score"], "level": verdict["risk_level"]}
        current["integrity"] = {"status": verdict["status"], "risk": risk,
                                "findings": verdict.get("findings", [])}
        if verdict["status"] == "changed":
            current["comparison"]["integrity_risk"] = risk
            # A high-severity integrity delta alone makes the cycle Suspicious even if
            # the raw comparisons above folded it away (e.g. file churn inside the
            # capped scan window).
            if risk["level"] in ("HIGH", "CRITICAL"):
                current["comparison"]["status"] = "Suspicious"
            # Freeze the trusted baseline (do NOT advance) so drift keeps alerting; keep
            # the latest observed state separately for context / a later rebase.
            baseline["integrity_observed"] = new_integrity
    baseline["schema"] = 2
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
            "  is not a change); processes and tasks compare INSTANCE COUNTS, so a\n"
            "  second copy of the same program IS reported; services are diffed by\n"
            "  name+state; symlinks are recorded, not hashed. Every cycle verifies a\n"
            "  host-integrity baseline and reports a weighted risk score. A corrupt\n"
            "  baseline is quarantined, not lost.\n\n"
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
    parser.add_argument("--rebase-integrity", action="store_true",
                        help="accept the CURRENT state as the trusted host-integrity baseline. "
                             "Without this, the trusted baseline is frozen on drift so a change "
                             "keeps alerting every cycle until you review and accept it here.")
    args = parser.parse_args()
    if args.interval < 10:
        parser.error("--interval must be at least 10 seconds")
    result = run_once(args.baseline, args.path, args.include_process_args, rebase=args.rebase_integrity)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not args.once:
        run_daemon(args.baseline, args.interval, args.path, args.include_process_args)


if __name__ == "__main__":
    main()
