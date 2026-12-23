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


_AUTHENTICODE_STATUS_NAMES = {
    0: "Valid", 1: "UnknownError", 2: "NotSigned", 3: "HashMismatch",
    4: "NotTrusted", 5: "Suspicious",
}


def _parse_authenticode(value):
    """Normalize the parsed PowerShell payload into {status, signer}.

    Handles both the enum name string ("Valid") and the numeric enum value (0), since
    ConvertTo-Json serializes the SignatureStatus enum as an integer unless cast to a
    string. A non-dict payload degrades to Unknown rather than raising."""
    if not isinstance(value, dict):
        return {"status": "Unknown", "signer": None}
    raw = value.get("status")
    if isinstance(raw, bool):
        status = "Unknown"
    elif isinstance(raw, int):
        status = _AUTHENTICODE_STATUS_NAMES.get(raw, "Unknown")
    else:
        status = str(raw) if raw else "Unknown"
    return {"status": status, "signer": value.get("signer")}


def verify_windows_signature(path, timeout=15):
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not powershell:
        return {"path": str(path), "status": "unavailable", "reason": "PowerShell not found"}
    # Pass the path via an ENVIRONMENT VARIABLE, not a positional $args: with
    # `powershell -Command "<script>" <arg>` the arg is NOT reliably bound to $args[0],
    # so the earlier form passed a null LiteralPath, Get-AuthenticodeSignature errored,
    # stdout came back empty, and EVERY file (even a signed one) reported "Unknown".
    # Env-var binding is both reliable and injection-safe (the path is never interpolated
    # into the script text). Emit Status as a string so we get "Valid", not the enum int.
    script = ("$s = Get-AuthenticodeSignature -LiteralPath $env:NETAUDIT_SIG_TARGET; "
              "[pscustomobject]@{ status = [string]$s.Status; "
              "signer = $s.SignerCertificate.Subject } | ConvertTo-Json -Compress")
    env = dict(os.environ)
    env["NETAUDIT_SIG_TARGET"] = str(path)
    try:
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                shell=False, encoding="utf-8", errors="replace", env=env)
        value = json.loads(result.stdout) if result.stdout.strip() else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"path": str(path), "status": "error"}
    out = _parse_authenticode(value)
    out["path"] = str(path)
    return out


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
        # gpg exits 0 for a cryptographically-good signature even when the key is not
        # certified/trusted. Do NOT report that as "Valid" (which an operator reads as
        # trustworthy): surface it as Untrusted with the signer shown, so cryptographic
        # validity and publisher trust are not conflated.
        lowered = output.lower()
        if ("not certified with a trusted signature" in lowered
                or "no indication that the signature belongs" in lowered
                or "self-signed" in lowered):
            return {"path": p, "status": "Untrusted", "signer": signer,
                    "reason": "good signature but key not certified/trusted"}
        return {"path": p, "status": "Valid", "signer": signer}
    if "BAD signature" in output:
        return {"path": p, "status": "Invalid"}
    if "NO_PUBKEY" in output or "public key" in output.lower():
        return {"path": p, "status": "Untrusted", "reason": "signing key not available"}
    return {"path": p, "status": "error"}


def verify_macos_signature(path, timeout=15):
    """Check a macOS code signature with `codesign -dvvv` (read-only).

    macOS signs bundles with codesign (not Authenticode/GPG). This reports whether the
    item is signed and its signing authority. It is a signature PRESENCE/identity check,
    not a full notarization/Gatekeeper trust verdict."""
    if not shutil.which("codesign"):
        return {"path": str(path), "status": "unavailable", "reason": "codesign not found"}
    try:
        result = subprocess.run(["codesign", "-dvvv", str(path)],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                shell=False, encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return {"path": str(path), "status": "error"}
    output = (result.stderr or "") + (result.stdout or "")
    if "not signed at all" in output.lower() or "code object is not signed" in output.lower():
        return {"path": str(path), "status": "NotSigned"}
    authority = None
    match = re.search(r"Authority=(.+)", output)
    if match:
        authority = match.group(1).strip()
    if result.returncode == 0 and authority:
        return {"path": str(path), "status": "Valid", "signer": authority}
    if authority:
        return {"path": str(path), "status": "Signed", "signer": authority}
    return {"path": str(path), "status": "Unknown"}


def verify_signature(path):
    """Dispatch to the platform's best available read-only verifier."""
    import platform
    system = platform.system().lower()
    if system == "windows":
        return verify_windows_signature(path)
    if system == "darwin":
        return verify_macos_signature(path)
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
