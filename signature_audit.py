"""Read-only file signature checks with platform-specific backends.

Windows uses Authenticode (Get-AuthenticodeSignature). Linux/macOS have no universal
Authenticode equivalent, but detached GPG signatures (the way tarballs and packages are
actually signed on those platforms) are common - so we verify a sibling `.sig`/`.asc`
with `gpg` when present, and report honestly ("unsigned"/"unavailable") otherwise.
Nothing here writes, installs, or trusts anything automatically; a signature status is
evidence for an analyst, not proof of safety.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess


def verify_windows_signature(path, timeout=15):
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not powershell:
        return {"path": str(path), "status": "unavailable", "reason": "PowerShell not found"}
    # The path is passed as a positional argument bound to $args[0], NOT interpolated
    # into the command string, so a crafted filename cannot inject PowerShell.
    script = "Get-AuthenticodeSignature -LiteralPath $args[0] | ConvertTo-Json -Compress"
    try:
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script, str(path)],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                shell=False, encoding="utf-8", errors="replace")
        value = json.loads(result.stdout) if result.stdout.strip() else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"path": str(path), "status": "error"}
    if not isinstance(value, dict):
        # ConvertTo-Json of an unexpected scalar/array shape - don't crash, report unknown.
        return {"path": str(path), "status": "Unknown"}
    cert = value.get("SignerCertificate")
    signer = cert.get("Subject") if isinstance(cert, dict) else None
    return {"path": str(path), "status": value.get("Status", "Unknown"), "signer": signer}


def verify_gpg_signature(path, timeout=15):
    """Verify a detached GPG signature (path.sig / path.asc) with gpg --verify.

    This is the realistic Linux/macOS signature path. Returns Unsigned when no detached
    signature file exists, Unavailable when gpg itself is missing, and maps gpg's verdict
    (exit 0 + 'Good signature') to Valid / Invalid / Untrusted (key not present)."""
    p = str(path)
    signature = None
    for suffix in (".sig", ".asc"):
        candidate = p + suffix
        if os.path.isfile(candidate):
            signature = candidate
            break
    if signature is None:
        return {"path": p, "status": "unsigned", "reason": "no detached .sig/.asc present"}
    gpg = shutil.which("gpg") or shutil.which("gpg2")
    if not gpg:
        return {"path": p, "status": "unavailable", "reason": "gpg not found"}
    try:
        result = subprocess.run([gpg, "--verify", signature, p],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                shell=False, encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return {"path": p, "status": "error"}
    # gpg writes its human-readable verdict to stderr, not stdout.
    output = (result.stderr or "") + (result.stdout or "")
    if result.returncode == 0:
        signer = None
        match = re.search(r'Good signature from "(.*?)"', output)
        if match:
            signer = match.group(1)
        return {"path": p, "status": "Valid", "signer": signer}
    if "BAD signature" in output:
        return {"path": p, "status": "Invalid"}
    if "NO_PUBKEY" in output or "public key" in output.lower():
        return {"path": p, "status": "Untrusted", "reason": "signing key not available"}
    return {"path": p, "status": "error"}


def verify_signature(path):
    """Dispatch to the platform's best available read-only verifier."""
    import platform
    if platform.system().lower() == "windows":
        return verify_windows_signature(path)
    return verify_gpg_signature(path)


def verify_paths(paths):
    """Verify many files and summarize by status, so callers get an actionable roll-up
    (e.g. how many binaries are signed vs unsigned) instead of raw per-file dumps."""
    results = []
    summary = {}
    for path in paths or []:
        record = verify_signature(path)
        results.append(record)
        status = record.get("status", "error")
        summary[status] = summary.get(status, 0) + 1
    return {"results": results, "summary": summary, "total": len(results)}
