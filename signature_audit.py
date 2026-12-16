"""Read-only file signature checks with platform-specific backends."""

from __future__ import annotations

import json
import shutil
import subprocess


def verify_windows_signature(path, timeout=15):
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not powershell:
        return {"path": str(path), "status": "unavailable", "reason": "PowerShell not found"}
    script = "Get-AuthenticodeSignature -LiteralPath $args[0] | ConvertTo-Json -Compress"
    try:
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script, str(path)],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                shell=False, encoding="utf-8", errors="replace")
        value = json.loads(result.stdout) if result.stdout.strip() else {}
        return {"path": str(path), "status": value.get("Status", "Unknown"),
                "signer": (value.get("SignerCertificate") or {}).get("Subject") if isinstance(value.get("SignerCertificate"), dict) else None}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"path": str(path), "status": "error"}


def verify_signature(path):
    import platform
    if platform.system().lower() == "windows":
        return verify_windows_signature(path)
    return {"path": str(path), "status": "not_supported", "reason": "No universal native signature verifier"}

