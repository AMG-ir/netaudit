#!/usr/bin/env python3
"""Local web dashboard for NetAudit."""

import argparse
import errno
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
import queue
import urllib.parse
import urllib.request
import ssl
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from concurrent.futures import ThreadPoolExecutor

import netaudit
import security_audit
import endpoint_audit
import advanced_audit
import ids_storage
import ids_engine
import ids_agent
import packet_capture
import agent_service
import cve_database
import firewall_adapters
import traffic_monitor
import vuln_center


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"


def resolve_state_dir():
    """
    Where the dashboard keeps its writable state (password record, scan history,
    IDS database, the private web-data/ folder).

    * NETAUDIT_STATE_DIR, when set, always wins.
    * Running from a source checkout that the current user can write to keeps
      the long-standing behaviour: state lives next to the code.
    * After a system install (install.sh's venv under /opt, pip's site-packages,
      or the .deb's /usr/lib/netaudit) or from a read-only checkout, state goes to a
      per-user directory instead: /var/lib/netaudit for root, otherwise
      $XDG_STATE_HOME/netaudit (default ~/.local/state/netaudit), or
      %LOCALAPPDATA%\\netaudit on Windows. Writing next to installed code
      would fail for a normal user and would mix state into the venv.
    """
    override = os.environ.get("NETAUDIT_STATE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    # site-packages / dist-packages: pip or the venv from install.sh.
    # /usr/... and /opt/...: the .deb package (code in /usr/lib/netaudit) or
    # another system-wide install. Never write state next to such code, even
    # as root.
    installed = (any(part in ("site-packages", "dist-packages") for part in ROOT.parts)
                 or (os.name == "posix" and len(ROOT.parts) > 1 and ROOT.parts[1] in ("usr", "opt")))
    if not installed and os.access(ROOT, os.W_OK):
        return ROOT
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "netaudit"
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/netaudit")
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "netaudit"


STATE_DIR = resolve_state_dir()


def ensure_state_dir():
    """Create the state directory if needed (private, 0700, unless it is the source checkout)."""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        if STATE_DIR != ROOT:
            os.chmod(STATE_DIR, 0o700)
    except OSError as error:
        raise SystemExit(f"Cannot create the dashboard state directory {STATE_DIR}: {error}\n"
                         "Set NETAUDIT_STATE_DIR to a directory you can write to.")

# Files whose *name* comes from an API request (agent baseline, CVE cache) may
# only ever be written inside this one directory. A full path is never
# accepted from a request: that would let any dashboard user overwrite
# arbitrary files as the user running the server.
WEB_DATA_DIR = STATE_DIR / "web-data"
CVE_CACHE_FILE = WEB_DATA_DIR / "cve-cache.json"
DEFAULT_AGENT_BASELINE = "netaudit-agent-baseline.json"
BASELINE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.json$")
# Directories the file-integrity features may hash. Empty means the feature is
# disabled. Filled from --integrity-root / NETAUDIT_INTEGRITY_ROOTS in main().
INTEGRITY_ROOTS = []
# Adds the "Secure" attribute to the session cookie. Turned on automatically
# with --certfile, or with --secure-cookies behind a TLS-terminating proxy.
SECURE_COOKIES = False

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# The complete list of options /api/scan understands. Anything else is
# rejected and, as a second line of defence, dropped before the scan starts,
# so a request can never set internal options such as history_file or
# auto_install_tools.
SCAN_OPTION_KEYS = frozenset({
    "targets", "profile", "discovery", "ports", "udp_ports", "ignore", "min_severity",
    "timeout", "retries", "threads", "max_hosts",
    "udp", "check_shares", "check_upnp", "fingerprint_os", "mac_lookup",
    "check_default_creds", "history", "skip_discovery", "audit",
})
STATE_LOCK = threading.Lock()
SESSION_LOCK = threading.Lock()
# Serialises SQLite history writes on their own lock, so a slow disk write no longer
# holds STATE_LOCK (which /api/status and other reads need). The in-memory HISTORY is
# mutated under STATE_LOCK; only the persisted snapshot is written under this lock.
HISTORY_DB_LOCK = threading.Lock()
HISTORY_FILE = STATE_DIR / "web_history.json"
HISTORY_DB = STATE_DIR / "web_history.sqlite3"
IDS_DB = STATE_DIR / "ids.sqlite3"
# Vulnerability Management Center store (assets, vuln history, remediation). Separate
# file so VMC retention never touches the IDS alert store.
VMC_DB = STATE_DIR / "vmc.sqlite3"
# Persisted 24h traffic histogram (hour -> bytes) so the heatmap survives a restart.
TRAFFIC_STATE_FILE = STATE_DIR / "traffic-hourly.json"
AUTH_FILE = STATE_DIR / ".netaudit_web_auth.json"
# Append-only security audit trail: logins, password changes, scans, IDS actions.
# Never stores the password or token itself, only who/what/when and the outcome.
AUDIT_LOG = STATE_DIR / "web_audit.log"
# Append-only, hash-chained audit trail (SQLite). The .log file above is kept as a
# second, independent copy (defense in depth); the DB is what the dashboard reads.
AUDIT_DB = STATE_DIR / "web_audit.sqlite3"
AUDIT_DB_LOCK = threading.Lock()
# No fixed default password: a known universal default ("1234" in the
# previous version) is itself a vulnerability the moment this dashboard is
# reachable from more than localhost. ensure_default_web_password() below
# generates a random one per installation instead and prints it once.
SESSION_COOKIE = "netaudit_session"
SESSION_TTL = 8 * 60 * 60
SESSIONS = {}
LOGIN_ATTEMPTS = {}
MAX_BODY_BYTES = 1_048_576
LOGIN_WINDOW = 15 * 60
LOGIN_LIMIT = 5
CANCEL_EVENT = threading.Event()
HISTORY = []
STATE = {
    "status": "idle",
    "job_id": None,
    "phase": "",
    "progress": 0,
    "message": "آمادهٔ شروع اسکن",
    "report": None,
    "error": None,
    "log": [],
    "risk_score": 0,
    "queue_position": 0,
}
JOB_QUEUE = queue.Queue()
JOBS = {}
# Bounded job history: every job used to be kept forever with its full report,
# so a long-running dashboard grew without limit. Keep the most recent N; older
# finished jobs are dropped (their report lives in scan history, not here).
MAX_JOBS = 50
ACTIVE_JOB_ID = None
JOB_LOCK = threading.Lock()


def set_active_job_id(job_id):
    global ACTIVE_JOB_ID
    with JOB_LOCK:
        ACTIVE_JOB_ID = job_id


def get_active_job_id():
    with JOB_LOCK:
        return ACTIVE_JOB_ID
# OSV ecosystems the dashboard will query. Bounding this prevents an arbitrary
# client string from reaching the advisory-fetch logic / outbound request.
CVE_ECOSYSTEMS = set(cve_database.OSV_ECOSYSTEMS)

# A client (browser refresh, keep-alive idle close, or a test client) disconnecting
# mid-request is NOT a server fault. socketserver's default handle_error prints a full
# traceback for it, which floods the log with scary-looking noise. Treat these as normal.
_BENIGN_SOCKET_ERRORS = (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, TimeoutError)
_BENIGN_SOCKET_ERRNOS = {errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED, errno.ETIMEDOUT}


def _log_server_error(context, exc):
    """One concise stderr line for a handled server-side error; a full traceback only when
    NETAUDIT_DEBUG is set. Keeps normal logs readable without losing the failure signal."""
    print(f"[!] {context}: {type(exc).__name__}: {exc}", file=sys.stderr)
    if os.environ.get("NETAUDIT_DEBUG"):
        traceback.print_exc()
IDS_ENGINE = ids_engine.IDSEngine(mode="detect")
IDS_AGENT = None          # ids_agent.IDSAgent, created in main() after ensure_state_dir()
IDS_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# UI localization (dashboard is bilingual: Persian default, English toggle).
#
# Every user-facing string the dashboard shows goes through this catalog so a
# Persian reader never sees an English message and an English reader never sees
# a Persian one. Technical identifiers (CSRF, OSV, reportlab, Scapy/Npcap,
# JSON/CSV/SARIF/PDF, alert/block/monitor, Host, IP, CIDR, Baseline, Snapshot,
# Rule, Detect, Block, UDP, UPnP, OS, MAC, ...) stay English in BOTH languages -
# they are proper nouns / CLI values, not translatable prose.
#
# The English strings are kept byte-for-byte identical to the previous hard-coded
# literals so the existing regression tests (which assert on substrings like
# "Unknown scan option", "disabled", "outside") keep passing.
# ---------------------------------------------------------------------------
API_TEXT = {
    "en": {
        # auth / sessions
        "auth_required": "Authentication required",
        "password_change_required": "Password change required before continuing",
        "csrf_required": "CSRF token required",
        "admin_required": "Administrator role required",
        "internal_error": "Internal error processing the request",
        "login_rate_limited": "Too many login attempts",
        "login_invalid": "Invalid password",
        "login_invalid_request": "Invalid request",
        "password_current_incorrect": "Current password is incorrect",
        "password_new_short": "New password must be at least 8 characters long",
        # request body
        "body_content_length": "Invalid Content-Length",
        "body_too_large": "Request body is too large",
        "body_not_object": "Request body must be a JSON object",
        "ids_must_be_list": "ids must be a list",
        # scan validation
        "scan_not_object": "Scan options must be a JSON object",
        "scan_unknown_options": "Unknown scan option(s): {keys}",
        "scan_min_severity": "Invalid min_severity",
        "scan_targets": "Targets must be a non-empty string up to 4096 characters",
        "scan_profile": "Invalid scan profile",
        "scan_discovery": "Invalid discovery mode",
        "scan_invalid_value": "Invalid value for {key}",
        "scan_range": "{key} must be between {low} and {high}",
        "scan_too_long": "{key} is too long or invalid",
        "scan_ports_error": "{key}: {exc}",
        "scan_bool": "{key} must be boolean",
        "targets_required": "Enter at least one IP, hostname or CIDR",
        "too_many_targets": "Target count ({count}) exceeds the limit of {max}",
        # integrity / baseline
        "baseline_invalid": "baseline must be a plain file name ending in .json (letters, digits, '.', '_' and '-' only, no folders). It is stored in the dashboard data directory.",
        "paths_list_limit": "paths must be a list of at most 10 entries",
        "integrity_roots_disabled": "File-integrity paths are disabled. Start the dashboard with --integrity-root DIR (repeatable) to allow specific directories.",
        "path_format": "each path must be a non-empty string of at most 512 characters",
        "path_absolute": "path must be absolute: {path}",
        "path_outside_roots": "path is outside the allowed integrity roots: {path}",
        "snapshot_not_object": "request body must be a JSON object",
        # ids
        "rule_id_required": "rule_id is required",
        "alert_id_required": "alert id is required",
        "alert_status_invalid": "status must be Needs Review, Acknowledged or Dismissed",
        "alert_not_found": "alert not found",
        "vmc_asset_not_found": "asset not found",
        "vmc_remediate_required": "asset_id, cve and status are required",
        "vmc_remediate_invalid": "invalid status or vulnerability not found",
        "ids_interface_type": "interface must be a string or omitted",
        "ids_count_int": "count must be an integer",
        "ids_count_range": "count must be between 0 and 100000",
        "ids_not_initialised": "IDS agent not initialised",
        "ids_capture_unavailable": "Packet capture needs Scapy + Npcap/libpcap and raw-socket privileges; not available here",
        # cve
        "ecosystem_unsupported": "unsupported ecosystem: {list}",
        "cve_db_locked": "the advisory cache location cannot be set through the API",
        "cve_unreachable": "Could not reach the advisory service (OSV). Check this server's internet connection and try again.",
        # export / history / routing
        "export_not_ready": "No report is ready yet",
        "history_not_found": "Historical report not found",
        "export_pdf_missing": "PDF export requires reportlab to be installed",
        "export_format_unsupported": "Output format not supported",
        "not_found": "Path not found",
        "cancel_no_active": "No active scan to cancel",
        # scan status (localized at read time so the banner follows the toggle)
        "status_queued": "Queued for scanning",
        "status_started": "Scan started from the queue",
        "status_starting": "Scan is preparing",
        "status_discovery": "Discovering {count} targets",
        "status_scanning": "Scanning {ip} ({index}/{total})",
        "status_complete": "Scan finished successfully",
        "status_error": "Scan stopped with an error",
        "status_cancel_requested": "Scan cancellation requested",
        "scan_cancelled_before_run": "Scan cancelled before it ran",
        "scan_cancelled": "Scan cancelled",
        # operational log lines
        "log_webhook_failed": "Webhook alert failed",
        "log_telegram_failed": "Telegram alert failed",
    },
    "fa": {
        "auth_required": "نیاز به احراز هویت است",
        "password_change_required": "قبل از ادامه باید رمز را تغییر دهید",
        "csrf_required": "توکن CSRF لازم است",
        "admin_required": "نقش مدیر (Administrator) لازم است",
        "internal_error": "خطای داخلی در پردازش درخواست",
        "login_rate_limited": "تعداد تلاش برای ورود بیش از حد است",
        "login_invalid": "رمز عبور نادرست است",
        "login_invalid_request": "درخواست نامعتبر است",
        "password_current_incorrect": "رمز فعلی نادرست است",
        "password_new_short": "رمز جدید باید حداقل ۸ نویسه باشد",
        "body_content_length": "مقدار Content-Length نامعتبر است",
        "body_too_large": "بدنهٔ درخواست بیش از حد بزرگ است",
        "body_not_object": "محتوای درخواس باید یک شیء JSON باشد",
        "ids_must_be_list": "ids باید یک فهرست باشد",
        "scan_not_object": "گزینه‌های اسکن باید یک شیء JSON باشد",
        "scan_unknown_options": "گزینهٔ ناشناخته در اسکن: {keys}",
        "scan_min_severity": "min_severity نامعتبر است",
        "scan_targets": "Targets باید رشته‌ای غیرخالی و حداکثر ۴۰۹۶ نویسه باشد",
        "scan_profile": "پروفایل اسکن نامعتبر است",
        "scan_discovery": "حالت کشف (Discovery) نامعتبر است",
        "scan_invalid_value": "مقدار {key} نامعتبر است",
        "scan_range": "{key} باید بین {low} و {high} باشد",
        "scan_too_long": "{key} بیش از حد بلند یا نامعتبر است",
        "scan_ports_error": "{key}: {exc}",
        "scan_bool": "{key} باید مقدار بولی باشد",
        "targets_required": "حداقل یک IP، hostname یا CIDR وارد کنید",
        "too_many_targets": "تعداد هدف‌ها ({count}) از سقف {max} بیشتر است",
        "baseline_invalid": "baseline باید یک نام فایل ساده با پسوند .json باشد (فقط حرف، رقم، '.', '_' و '-'، بدون پوشه). این فایل در پوشهٔ دادهٔ داشبورد ذخیره می‌شود.",
        "paths_list_limit": "paths باید فهرستی حداکثر ۱۰ تایی باشد",
        "integrity_roots_disabled": "مسیرهای یکپارچگی فایل غیرفعال هستند. داشبورد را با --integrity-root DIR (قابل تکرار) اجرا کنید تا پوشه‌های مشخص مجاز شوند.",
        "path_format": "هر مسیر باید رشته‌ای غیرخالی و حداکثر ۵۱۲ نویسه باشد",
        "path_absolute": "مسیر باید مطلق باشد: {path}",
        "path_outside_roots": "مسیر خارج از پوشه‌های مجاز یکپارچگی است: {path}",
        "snapshot_not_object": "بدنهٔ درخواست باید یک شیء JSON باشد",
        "rule_id_required": "rule_id لازم است",
        "alert_id_required": "شناسه هشدار لازم است",
        "alert_status_invalid": "وضعیت باید Needs Review، Acknowledged یا Dismissed باشد",
        "alert_not_found": "هشدار پیدا نشد",
        "vmc_asset_not_found": "دارایی یافت نشد",
        "vmc_remediate_required": "asset_id، cve و status لازم‌اند",
        "vmc_remediate_invalid": "وضعیت نامعتبر است یا آسیب‌پذیری یافت نشد",
        "ids_interface_type": "interface باید رشته باشد یا ارسال نشود",
        "ids_count_int": "count باید عدد صحیح باشد",
        "ids_count_range": "count باید بین ۰ و ۱۰۰۰۰۰ باشد",
        "ids_not_initialised": "ایجنت IDS مقداردهی نشده است",
        "ids_capture_unavailable": "برای بسته‌گیری به Scapy + Npcap/libpcap و دسترسی raw-socket نیاز است؛ در این محیط در دسترس نیست",
        "ecosystem_unsupported": "اکوسیستم پشتیبانی‌نشده: {list}",
        "cve_db_locked": "محل کش advisory از طریق API قابل تنظیم نیست",
        "cve_unreachable": "سرویس advisory (OSV) در دسترس نبود. اتصال اینترنت این سرور را بررسی کنید و دوباره تلاش کنید.",
        "export_not_ready": "هنوز گزارشی آماده نیست",
        "history_not_found": "گزارش تاریخی پیدا نشد",
        "export_pdf_missing": "برای خروجی PDF باید reportlab نصب باشد",
        "export_format_unsupported": "فرمت خروجی پشتیبانی نمی‌شود",
        "not_found": "مسیر پیدا نشد",
        "cancel_no_active": "اسکن فعالی برای لغو وجود ندارد",
        "status_queued": "در صف اسکن قرار گرفت",
        "status_started": "اسکن از صف خارج شد و شروع شد",
        "status_starting": "اسکن در حال آماده‌سازی است",
        "status_discovery": "در حال کشف {count} هدف",
        "status_scanning": "در حال اسکن {ip} ({index}/{total})",
        "status_complete": "اسکن با موفقیت تمام شد",
        "status_error": "اسکن با خطا متوقف شد",
        "status_cancel_requested": "درخواست لغو اسکن ثبت شد",
        "scan_cancelled_before_run": "اسکن قبل از اجرا لغو شد",
        "scan_cancelled": "اسکن لغو شد",
        "log_webhook_failed": "ارسال هشدار Webhook ناموفق بود",
        "log_telegram_failed": "ارسال هشدار Telegram ناموفق بود",
    },
}
# English is the safe server-side fallback (non-UI callers, tests); the browser
# always sends X-Netaudit-Lang, and its own initial language is Persian.


class I18nError(ValueError):
    """A deliberate, user-facing validation error.

    Subclasses ValueError so every existing ``except ValueError`` /
    ``assertRaisesRegex(ValueError, ...)`` keeps working, and ``str(exc)`` is the
    English text (backward compatible). The ``key``/``params`` let the request
    layer return the message in the viewer's language."""

    def __init__(self, _key, **params):
        self.key = _key
        self.params = params
        super().__init__(API_TEXT["en"].get(_key, _key).format(**params))


def request_lang(handler):
    """Resolve the UI language for a request from its headers.

    Defaults to English when the handler carries no headers (unit tests that call
    ``client_error`` with a bare stub, or non-UI callers). The browser always sends
    ``X-Netaudit-Lang`` so real users get their selected language."""
    headers = getattr(handler, "headers", None)
    raw = ""
    if headers is not None:
        try:
            raw = headers.get("X-Netaudit-Lang") or headers.get("Accept-Language") or ""
        except Exception:
            raw = ""
    token = raw.split(",")[0].strip().lower()
    if token.startswith("en"):
        return "en"
    if token.startswith("fa"):
        return "fa"
    return "en"


def localize(key, lang, **params):
    table = API_TEXT.get(lang) or API_TEXT["en"]
    template = table.get(key) or API_TEXT["en"].get(key) or key
    try:
        return template.format(**params)
    except (KeyError, IndexError):
        return template


class ScanCancelled(Exception):
    def __init__(self, key="scan_cancelled", **params):
        self.key = key
        self.params = params
        super().__init__(API_TEXT["en"].get(key, key).format(**params))


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 240000).hex()


def load_auth_record():
    try:
        record = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        if isinstance(record, dict) and record.get("salt") and record.get("digest"):
            return record
    except (OSError, ValueError):
        pass
    return None


def write_auth_record(password, must_change=False):
    ensure_state_dir()
    salt = secrets.token_bytes(16)
    AUTH_FILE.write_text(json.dumps({
        "algorithm": "PBKDF2-HMAC-SHA256",
        "iterations": 240000,
        "salt": salt.hex(),
        "digest": password_digest(password, salt),
        "must_change": bool(must_change),
    }, indent=2), encoding="utf-8")
    try:
        AUTH_FILE.chmod(0o600)
    except OSError:
        pass
    # NOTE: 0o600 is only enforced on POSIX. On Windows os.chmod is a no-op for
    # access control - the file inherits the parent directory's ACL. Protect the
    # state directory at the filesystem level there; this call is best-effort.


def ensure_default_web_password():
    """
    On first run (no auth file yet), generate a random temporary password,
    store its hash with must_change=True, and return the PLAINTEXT password
    so the caller (main()) can show it to the operator exactly once - nothing
    after this function ever has access to it again, only its hash.
    Returns None if an auth file already existed (nothing to bootstrap).
    """
    if load_auth_record():
        return None
    temporary_password = secrets.token_urlsafe(9)  # ~12 chars, URL-safe
    write_auth_record(temporary_password, must_change=True)
    return temporary_password


def set_web_password():
    first = getpass.getpass("New NetAudit web password: ")
    second = getpass.getpass("Repeat password: ")
    if len(first) < 8:
        raise SystemExit("Password must be at least 8 characters long.")
    if first != second:
        raise SystemExit("Passwords do not match.")
    write_auth_record(first, must_change=False)
    print(f"Web password saved to {AUTH_FILE}")


def verify_web_password(password):
    record = load_auth_record()
    if not record:
        return False
    try:
        salt = bytes.fromhex(record["salt"])
        digest = password_digest(password, salt)
        return hmac.compare_digest(digest, record["digest"])
    except (TypeError, ValueError, KeyError):
        return False


def auth_requires_change():
    record = load_auth_record()
    return bool(record and record.get("must_change"))


def session_csrf_token(token):
    with SESSION_LOCK:
        session = SESSIONS.get(token)
        return session.get("csrf") if isinstance(session, dict) else None


def session_role(token):
    with SESSION_LOCK:
        session = SESSIONS.get(token)
        # Deny-by-default: a missing/expired session must NOT resolve to "admin".
        # Returning "admin" here meant an admin-only route could pass its role gate
        # in the window where the session had already been dropped.
        return session.get("role") if isinstance(session, dict) else None


def change_web_password(current, new_password):
    if not verify_web_password(current):
        raise I18nError("password_current_incorrect")
    if len(new_password) < 8:
        raise I18nError("password_new_short")
    write_auth_record(new_password, must_change=False)
    # Changing the password must not leave any previously issued session alive -
    # otherwise a stolen session survives the very action taken to lock out an
    # attacker. Invalidate every session; the operator logs back in with the new
    # password.
    with SESSION_LOCK:
        SESSIONS.clear()


def audit_log(event, ip=None, result=None, detail=None):
    """Append one structured line to the security audit trail.

    Never writes the password, the session token or the CSRF token - only the
    event type, source IP, outcome and a short non-secret detail."""
    record = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event,
              "ip": ip, "result": result}
    if detail:
        record["detail"] = str(detail)[:200]
    try:
        line = json.dumps(record, ensure_ascii=False)
        descriptor = os.open(str(AUDIT_LOG), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except (OSError, SystemExit):
        # ensure_state_dir() can raise SystemExit (not an OSError) if the state dir
        # became unwritable mid-run; catching only OSError here would let it escape
        # and drop the connection without a response. Audit logging must never do that.
        pass


def _open_audit_db():
    """Open (and lazily create) the append-only audit database."""
    ensure_state_dir()
    connection = sqlite3.connect(AUDIT_DB, timeout=5)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            seq INTEGER PRIMARY KEY,
            ts TEXT NOT NULL,
            actor TEXT,
            ip TEXT,
            os TEXT,
            browser TEXT,
            event TEXT NOT NULL,
            result TEXT,
            detail TEXT,
            prev_hash TEXT NOT NULL,
            row_hash TEXT NOT NULL
        )
    """)
    connection.commit()
    return connection


def _audit_row_hash(seq, ts, actor, ip, os_name, browser, event, result, detail, prev_hash):
    """Canonical hash over every field of a row plus the previous row's hash.

    Chaining each row to the previous one makes the trail tamper-evident: editing,
    reordering or deleting any earlier row changes all subsequent hashes, which
    verify_audit_chain() detects. `browser` is included so it cannot be silently
    rewritten without breaking the chain."""
    payload = "|".join(str(part) for part in
                       (seq, ts, actor, ip, os_name, browser, event, result, detail, prev_hash))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ua_parse(user_agent):
    """Best-effort (os, browser) from a User-Agent string. Never raises; returns
    ('Unknown', 'Unknown') for empty/odd input. This is a hint for the operator,
    not a security decision, so a coarse parse is fine."""
    ua = user_agent or ""
    low = ua.lower()
    if "windows nt 10" in low or "windows nt 11" in low:
        os_name = "Windows 10/11"
    elif "windows nt 6.3" in low:
        os_name = "Windows 8.1"
    elif "windows" in low:
        os_name = "Windows"
    elif "android" in low:
        os_name = "Android"
    elif "iphone" in low or "ipad" in low or "ios" in low:
        os_name = "iOS"
    elif "mac os x" in low or "macintosh" in low:
        os_name = "macOS"
    elif "cros" in low:
        os_name = "ChromeOS"
    elif "linux" in low:
        os_name = "Linux"
    else:
        os_name = "Unknown"
    if "edg/" in low:
        browser = "Edge"
    elif "opr/" in low or "opera" in low:
        browser = "Opera"
    elif "chrome/" in low or "chromium/" in low:
        browser = "Chrome"
    elif "firefox/" in low:
        browser = "Firefox"
    elif "safari/" in low:
        browser = "Safari"
    elif "curl/" in low:
        browser = "curl"
    elif "python" in low or "urllib" in low:
        browser = "script"
    else:
        browser = "Unknown"
    return os_name, browser


def _request_context(handler, token=None):
    """Derive (actor, ip, os, browser) for an audit entry from a request handler.

    IP honours the first X-Forwarded-For hop so that, behind the documented nginx
    reverse proxy, the real client is recorded rather than 127.0.0.1. The actor is
    the single admin role plus an 8-char session fingerprint, so different people
    (or machines) sharing one password are still distinguishable in the log."""
    ip = None
    try:
        forwarded = handler.headers.get("X-Forwarded-For", "")
        if forwarded:
            ip = forwarded.split(",")[0].strip()
        if not ip:
            ip = handler.client_address[0]
    except (AttributeError, IndexError, TypeError):
        ip = "unknown"
    os_name, browser = _ua_parse(handler.headers.get("User-Agent", ""))
    sess = token
    if sess is None:
        try:
            sess = session_from_request(handler)
        except Exception:
            sess = None
    if sess:
        fingerprint = hashlib.sha256(sess.encode("utf-8")).hexdigest()[:8]
        actor = "admin#" + fingerprint
    else:
        actor = "anonymous"
    return actor, ip, os_name, browser


def append_audit(actor, ip, os_name, browser, event, result=None, detail=None):
    """Append one entry to the hash-chained audit trail. Never raises: an audit
    failure must not break the request it is trying to record."""
    try:
        with AUDIT_DB_LOCK:
            connection = _open_audit_db()
            try:
                last = connection.execute(
                    "SELECT seq, row_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last[1] if last else "GENESIS"
                seq = (last[0] + 1) if last else 1
                ts = time.strftime("%Y-%m-%dT%H:%M:%S")
                safe_detail = str(detail)[:200] if detail is not None else None
                row_hash = _audit_row_hash(seq, ts, actor, ip, os_name or "", browser or "",
                                           event, result, safe_detail, prev_hash)
                connection.execute(
                    "INSERT INTO audit_log (seq, ts, actor, ip, os, browser, event, result, detail, prev_hash, row_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (seq, ts, actor, ip, os_name, browser, event, result, safe_detail, prev_hash, row_hash),
                )
                connection.commit()
            finally:
                connection.close()
    except (sqlite3.Error, OSError, SystemExit):
        pass


def audit_event(handler, event, result=None, detail=None, token=None):
    """Primary audit API used by request handlers: records WHO (actor), FROM WHERE
    (ip), ON WHAT (os/browser), DID WHAT (event/result/detail). Writes both the
    legacy line file and the tamper-evident DB chain."""
    actor, ip, os_name, browser = _request_context(handler, token=token)
    audit_log(event, ip=ip, result=result, detail=detail)   # legacy file copy
    append_audit(actor, ip, os_name, browser, event, result, detail)


def verify_audit_chain():
    """Recompute the hash chain and report whether it is intact. Returns a dict
    {checked, ok, first_bad_seq}. A gap in seq or a mismatched hash means someone
    tampered with (or truncated) the trail."""
    try:
        with AUDIT_DB_LOCK:
            connection = _open_audit_db()
            try:
                rows = connection.execute(
                    "SELECT seq, ts, actor, ip, os, browser, event, result, detail, prev_hash, row_hash "
                    "FROM audit_log ORDER BY seq ASC"
                ).fetchall()
            finally:
                connection.close()
    except (sqlite3.Error, OSError):
        return {"checked": 0, "ok": True, "first_bad_seq": None}
    prev_hash = "GENESIS"
    expected_seq = 1
    for row in rows:
        seq, ts, actor, ip, os_name, browser, event, result, detail, stored_prev, stored_hash = row
        if seq != expected_seq:
            return {"checked": expected_seq - 1, "ok": False, "first_bad_seq": seq}
        if stored_prev != prev_hash:
            return {"checked": seq, "ok": False, "first_bad_seq": seq}
        recomputed = _audit_row_hash(seq, ts, actor, ip, os_name or "", browser or "",
                                     event, result, detail, prev_hash)
        if not hmac.compare_digest(recomputed, stored_hash):
            return {"checked": seq, "ok": False, "first_bad_seq": seq}
        prev_hash = stored_hash
        expected_seq += 1
    return {"checked": len(rows), "ok": True, "first_bad_seq": None}


def read_audit(limit=300, offset=0, event=None, ip=None):
    """Return newest-first audit entries (plus total count and chain integrity)."""
    where, params = [], []
    if event:
        where.append("event = ?")
        params.append(event)
    if ip:
        where.append("ip = ?")
        params.append(ip)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    try:
        with AUDIT_DB_LOCK:
            connection = _open_audit_db()
            try:
                total = connection.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                rows = connection.execute(
                    "SELECT seq, ts, actor, ip, os, browser, event, result, detail "
                    "FROM audit_log" + clause + " ORDER BY seq DESC LIMIT ? OFFSET ?",
                    params + [max(1, min(int(limit), 1000)), max(0, int(offset))],
                ).fetchall()
            finally:
                connection.close()
    except (sqlite3.Error, OSError, ValueError):
        total, rows = 0, []
    entries = [{"seq": r[0], "time": r[1], "actor": r[2], "ip": r[3], "os": r[4],
                "browser": r[5], "event": r[6], "result": r[7], "detail": r[8]} for r in rows]
    return {"entries": entries, "total": total, "integrity": verify_audit_chain()}


def open_history_db():
    ensure_state_dir()
    connection = sqlite3.connect(HISTORY_DB, timeout=5)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id TEXT PRIMARY KEY,
            created TEXT NOT NULL,
            target TEXT NOT NULL,
            scanned INTEGER NOT NULL,
            hosts INTEGER NOT NULL,
            findings INTEGER NOT NULL,
            options_json TEXT NOT NULL,
            report_json TEXT NOT NULL
        )
    """)
    connection.commit()
    return connection


def session_from_request(handler):
    cookie_header = handler.headers.get("Cookie", "")
    cookies = {}
    for item in cookie_header.split(";"):
        if "=" in item:
            key, value = item.strip().split("=", 1)
            cookies[key] = value
    token = cookies.get(SESSION_COOKIE)
    if not token:
        return None
    with SESSION_LOCK:
        session = SESSIONS.get(token)
        created = session.get("created") if isinstance(session, dict) else session
        if created is None or time.time() - created > SESSION_TTL:
            SESSIONS.pop(token, None)
            return None
    return token


def login_allowed(ip):
    now = time.time()
    with SESSION_LOCK:
        attempts = [stamp for stamp in LOGIN_ATTEMPTS.get(ip, []) if now - stamp < LOGIN_WINDOW]
        LOGIN_ATTEMPTS[ip] = attempts
        return len(attempts) < LOGIN_LIMIT


def record_login_attempt(ip, success=False):
    with SESSION_LOCK:
        if success:
            LOGIN_ATTEMPTS.pop(ip, None)
        else:
            LOGIN_ATTEMPTS.setdefault(ip, []).append(time.time())


def _purge_expired_state():
    """Bound long-run memory by dropping expired sessions and stale rate-limit buckets.

    Both dicts previously shrank only when a token/IP was touched again: a session
    that was never used again, or a login-attempt bucket for an IP that never returns,
    lived for the process lifetime. On a dashboard that runs for weeks this grows
    without bound. Called opportunistically right after a successful login (an existing
    write path), so no extra thread is needed.
    """
    now = time.time()
    with SESSION_LOCK:
        for token in [t for t, s in SESSIONS.items()
                      if not isinstance(s, dict) or now - s.get("created", 0) > SESSION_TTL]:
            SESSIONS.pop(token, None)
        for ip in [ip for ip, stamps in LOGIN_ATTEMPTS.items()
                   if not any(now - stamp < LOGIN_WINDOW for stamp in stamps)]:
            LOGIN_ATTEMPTS.pop(ip, None)


def load_web_history():
    global HISTORY
    connection = open_history_db()
    try:
        count = connection.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        if count == 0 and HISTORY_FILE.exists():
            try:
                legacy = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
                if isinstance(legacy, list):
                    HISTORY = legacy[:20]
                    connection.close()
                    save_web_history()
                    return
            except (OSError, ValueError):
                pass
        rows = connection.execute(
            "SELECT id, created, target, scanned, hosts, findings, options_json, report_json "
            "FROM scan_history ORDER BY created DESC LIMIT 20"
        ).fetchall()
        # A single corrupt row (bad options/report JSON) used to raise and abort the
        # whole load, so one damaged record hid the entire history. Skip bad rows.
        parsed_rows = []
        for row in rows:
            try:
                parsed_rows.append({
                    "id": row[0], "created": row[1], "target": row[2],
                    "scanned": row[3], "hosts": row[4], "findings": row[5],
                    "options": json.loads(row[6]), "report": json.loads(row[7])})
            except (ValueError, TypeError):
                continue
        HISTORY = parsed_rows
    finally:
        connection.close()


def save_web_history(rows=None):
    # rows defaults to a snapshot of the current in-memory history taken under
    # STATE_LOCK; callers that already hold a snapshot (record_history) pass it in so
    # the disk write never happens while STATE_LOCK is held.
    if rows is None:
        with STATE_LOCK:
            rows = list(HISTORY[:20])
    with HISTORY_DB_LOCK:
        connection = open_history_db()
        try:
            connection.execute("DELETE FROM scan_history")
            connection.executemany(
                "INSERT INTO scan_history "
                "(id, created, target, scanned, hosts, findings, options_json, report_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(entry["id"], entry["created"], entry["target"], entry["scanned"],
                  entry["hosts"], entry["findings"], json.dumps(entry["options"], ensure_ascii=False),
                  json.dumps(entry["report"], ensure_ascii=False)) for entry in rows[:20]],
            )
            connection.commit()
        finally:
            connection.close()


def record_history(report, options):
    entry = {
        "id": uuid.uuid4().hex,
        "created": report["started"],
        "target": report["target"],
        "scanned": report["scanned"],
        "hosts": len(report["hosts"]),
        "findings": sum(len(host["findings"]) for host in report["hosts"]),
        "options": {"profile": options.get("profile", "standard"),
                    "min_severity": options.get("min_severity", "INFO")},
        "report": report,
    }
    with STATE_LOCK:
        HISTORY.insert(0, entry)
        del HISTORY[20:]
        snapshot = list(HISTORY)
    # Persist OUTSIDE STATE_LOCK so /api/status and other reads are not blocked on disk.
    save_web_history(snapshot)
    return entry


def delete_history(ids=None, delete_all=False):
    """Remove selected scan-history entries (or all of them) and re-persist.

    Returns the number removed. The deletion itself is recorded in the append-only
    audit trail by the caller, so erasing history cannot erase its own trace."""
    if delete_all:
        with STATE_LOCK:
            removed = len(HISTORY)
            HISTORY.clear()
            snapshot = []
        save_web_history(snapshot)
        return removed
    wanted = {str(x) for x in (ids or []) if x}
    if not wanted:
        return 0
    with STATE_LOCK:
        before = len(HISTORY)
        HISTORY[:] = [entry for entry in HISTORY if str(entry.get("id")) not in wanted]
        removed = before - len(HISTORY)
        snapshot = list(HISTORY)
    if removed:
        save_web_history(snapshot)
    return removed


def profile_defaults(profile):
    defaults = {
        "quick": {"ports": "common", "timeout": 0.5, "retries": 0, "threads": 200,
                  "discovery": "tcp"},
        "standard": {"ports": "common", "timeout": 0.8, "retries": 1, "threads": 200},
        "deep": {"ports": "all", "timeout": 1.0, "retries": 2, "threads": 300,
                   "udp": True, "check_shares": True, "check_upnp": True,
                   "fingerprint_os": True, "mac_lookup": True, "discovery": "thorough"},
    }
    return dict(defaults.get(profile, defaults["standard"]))


def update_state(**values):
    job_id = values.get("job_id")
    # Accept a localization key for the status banner / activity log so the text
    # is rendered in the VIEWER's language at read time (in /api/status), not
    # baked in at the language of whoever triggered the action.
    message_key = values.pop("message_key", None)
    message_params = values.pop("message_params", None) or {}
    if message_key is not None:
        values["message_key"] = message_key
        values["message_params"] = message_params
        values["message"] = localize(message_key, "en", **message_params)  # stable fallback
    with STATE_LOCK:
        if message_key is not None:
            new_entry = {"key": message_key, "params": message_params}
            last = STATE.get("log") or []
            prev = last[-1] if last else None
            if prev != new_entry:
                log_entries = list(last)
                log_entries.append(new_entry)
                STATE["log"] = log_entries[-80:]
                values["log"] = STATE["log"]
        elif values.get("message") and values["message"] != STATE.get("message"):
            log_entries = list(STATE.get("log", []))
            log_entries.append({"text": values["message"]})
            STATE["log"] = log_entries[-80:]
            values["log"] = STATE["log"]
        STATE.update(values)
    if job_id:
        with JOB_LOCK:
            job = JOBS.get(job_id)
            if job:
                for key, value in values.items():
                    if key not in ("report",):
                        job[key] = value


def parse_targets(raw_targets):
    targets = [item for item in re.split(r"[\s,]+", raw_targets.strip()) if item]
    if not targets:
        raise I18nError("targets_required")
    return targets


def filter_report(report, minimum_severity):
    # Delegate to the scanner's single, crash-safe severity filter so the dashboard and
    # CLI never diverge (and an unexpected finding label hides nothing rather than raising).
    netaudit.filter_report_findings(report, minimum_severity)


def enrich_risk(report):
    # Delegate to the single weighted, saturating risk model in security_audit so the
    # dashboard/alert risk is not a linear count of findings. Keys kept for the UI.
    for host in report.get("hosts", []):
        host["risk_score"] = security_audit.compute_risk(host.get("findings", []))["score"]
    overall = security_audit.compute_risk(
        [f for host in report.get("hosts", []) for f in host.get("findings", [])]
    )
    report["risk_score"] = overall["score"]
    report["risk_level"] = overall["level"]
    return report


# ----------------------------------------------------------- Live traffic monitor
# Rolling per-second throughput series for the dashboard's Traffic tab. Kept in memory
# (bounded) so a page reload still shows recent history; never persisted, never raises.
TRAFFIC_LOCK = threading.Lock()
TRAFFIC = {"prev": None, "prev_time": None, "series": [], "last_result": None,
           "hourly": {}, "analytics_cache": {"t": 0.0, "data": None},
           "saved_hour": None}
MAX_TRAFFIC_POINTS = 180
TRAFFIC_HOURS = 24            # width of the persisted usage heatmap
TRAFFIC_ANALYTICS_TTL = 2.0   # recompute IDS flow/timeline analytics at most every N s
# Sampling shells out (powershell / netstat), which can take seconds on Windows. If the
# 1.5s poll overlaps a slow sample, we must NOT pile up subprocesses: a non-blocking
# busy-lock makes concurrent callers return the last cached result instead.
TRAFFIC_BUSY = threading.Lock()
# Serializes VMC writes/reads; the store is opened per-request with
# check_same_thread=False so the dashboard thread pool can share it safely under this lock.
VMC_LOCK = threading.Lock()


def _vmc_advisories():
    """Load operator/OSV advisories from the CVE cache for VMC matching.

    Best-effort: a missing or corrupt cache yields an empty list, so assets and history
    still populate and the VMC simply reports no vulnerabilities until an advisory
    source exists -- honest, never fabricated."""
    try:
        cache = cve_database.load_database(CVE_CACHE_FILE)
    except Exception as error:  # noqa: BLE001 - advisory cache is optional
        _log_server_error("vmc advisory cache read failed", error)
        return []
    return vuln_center.load_advisories(cache=cache)


def _load_traffic_hourly():
    """Best-effort restore of the persisted 24h histogram into TRAFFIC["hourly"]."""
    try:
        with open(TRAFFIC_STATE_FILE, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        if isinstance(raw, dict):
            with TRAFFIC_LOCK:
                for key, value in raw.items():
                    try:
                        hour_key = int(key)
                        if isinstance(value, dict):
                            TRAFFIC["hourly"][hour_key] = {
                                "rx": float(value.get("rx", 0)),
                                "tx": float(value.get("tx", 0))}
                    except (ValueError, TypeError):
                        continue
    except (OSError, ValueError):
        pass


def _save_traffic_hourly():
    """Persist the histogram; only writes when the current hour bucket changed, so a
    1.5s poll does not touch the disk every time. Never raises."""
    try:
        with TRAFFIC_LOCK:
            hour_key = int(time.time() // 3600)
            if TRAFFIC.get("saved_hour") == hour_key:
                return
            snapshot = {str(k): v for k, v in TRAFFIC["hourly"].items()}
            TRAFFIC["saved_hour"] = hour_key
        ensure_state_dir()
        tmp = str(TRAFFIC_STATE_FILE) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle)
        os.replace(tmp, str(TRAFFIC_STATE_FILE))
        try:
            os.chmod(str(TRAFFIC_STATE_FILE), 0o600)
        except OSError:
            pass
    except OSError:
        pass


def _traffic_analytics(now):
    """IDS-derived protocol counts + top talkers + an alerts-per-bucket timeline,
    cached briefly so the fast traffic poll stays light. IDS is experimental: when
    capture is off these come back empty (honestly), never fabricated."""
    with TRAFFIC_LOCK:
        cache = TRAFFIC["analytics_cache"]
        if cache["data"] is not None and now - cache["t"] < TRAFFIC_ANALYTICS_TTL:
            return cache["data"]
    analytics = {"protocols": [], "top_talkers": [], "sources_seen": 0,
                 "active": False, "alerts_timeline": [], "capture_running": False}
    try:
        with IDS_LOCK:
            running = bool(IDS_AGENT and IDS_AGENT.thread and IDS_AGENT.thread.is_alive())
        analytics["capture_running"] = running
        if IDS_ENGINE is not None:
            analytics.update(IDS_ENGINE.flow_analytics())
        db = ids_storage.open_store(IDS_DB)
        try:
            analytics["alerts_timeline"] = ids_storage.alerts_timeline(
                db, now - 15 * 60, now, 60)
        finally:
            db.close()
    except (OSError, ValueError, sqlite3.Error):
        # IDS store may not exist yet; leave whatever partial data we gathered.
        pass
    with TRAFFIC_LOCK:
        TRAFFIC["analytics_cache"] = {"t": now, "data": analytics}
    return analytics


def _empty_traffic():
    return {"available": False, "source": None, "current": None, "series": [],
            "totals": {}, "connections": None, "interfaces": [],
            "heatmap": [], "analytics": {}}


def build_traffic_point():
    """Sample interface counters + connections, diff against the previous sample, and
    append a bounded per-second point. Returns a dict safe to JSON-serialize. Concurrent
    calls (overlapping polls) reuse the last result rather than spawning a second sample."""
    if not TRAFFIC_BUSY.acquire(blocking=False):
        with TRAFFIC_LOCK:
            return TRAFFIC.get("last_result") or _empty_traffic()
    try:
        return _sample_traffic_locked()
    finally:
        TRAFFIC_BUSY.release()


def _sample_traffic_locked():
    snap = traffic_monitor.snapshot()
    now = snap["captured_at"]
    point = None
    with TRAFFIC_LOCK:
        prev = TRAFFIC["prev"]
        prev_time = TRAFFIC["prev_time"]
        if prev and prev_time:
            elapsed = now - prev_time
            if elapsed > 0:
                agg = traffic_monitor.rates(prev, snap["interfaces"], elapsed)
                per_iface = {name: {"rx_bps": round(v["rx_bps"], 1), "tx_bps": round(v["tx_bps"], 1),
                                    "rx_pps": round(v["rx_pps"], 1), "tx_pps": round(v["tx_pps"], 1)}
                             for name, v in agg["per_interface"].items()}
                point = {
                    "t": round(now, 2),
                    "rx_bps": round(agg["rx_bps"], 1),
                    "tx_bps": round(agg["tx_bps"], 1),
                    "rx_pps": round(agg["rx_pps"], 1),
                    "tx_pps": round(agg["tx_pps"], 1),
                    "total_bps": round(agg["rx_bps"] + agg["tx_bps"], 1),
                    "per_interface": per_iface,
                    "conns": snap["connections"],
                }
                TRAFFIC["series"].append(point)
                if len(TRAFFIC["series"]) > MAX_TRAFFIC_POINTS:
                    del TRAFFIC["series"][:-MAX_TRAFFIC_POINTS]
                # Accumulate bytes moved in this interval into the current hour bucket
                # (bytes = rate * elapsed), so the heatmap reflects real volume even
                # if the server is only polled intermittently.
                hour_key = int(now // 3600)
                bucket = TRAFFIC["hourly"].setdefault(hour_key, {"rx": 0.0, "tx": 0.0})
                bucket["rx"] += agg["rx_bps"] * elapsed
                bucket["tx"] += agg["tx_bps"] * elapsed
                cutoff = hour_key - TRAFFIC_HOURS
                for stale in [k for k in TRAFFIC["hourly"] if k < cutoff]:
                    del TRAFFIC["hourly"][stale]
        TRAFFIC["prev"] = snap["interfaces"]
        TRAFFIC["prev_time"] = now
        series = list(TRAFFIC["series"])
        hourly = dict(TRAFFIC["hourly"])
    current_hour = int(now // 3600)
    heatmap = [{"hour": h * 3600,
                "rx_bytes": round(hourly.get(h, {}).get("rx", 0)),
                "tx_bytes": round(hourly.get(h, {}).get("tx", 0))}
               for h in range(current_hour - TRAFFIC_HOURS + 1, current_hour + 1)]
    result = {
        "available": snap["available"],
        "source": snap["source"],
        "current": point,
        "series": series,
        "totals": snap["totals"],
        "connections": snap["connections"],
        "interfaces": [{"name": name, **stats} for name, stats in snap["interfaces"].items()],
        "heatmap": heatmap,
        "analytics": _traffic_analytics(now),
    }
    with TRAFFIC_LOCK:
        TRAFFIC["last_result"] = result
    _save_traffic_hourly()
    return result


# --------------------------------------------------------------- Topology mapper
TOPOLOGY_BASELINE_FILE = STATE_DIR / "topology-baseline.json"
_SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_NODE_TYPE_PRIORITY = {"local": 3, "gateway": 2, "host": 1, "observed": 0}


def _topology_clean_ip(value):
    """Reduce an address that may carry a zone id, brackets or a :port suffix to a
    bare IP string, or None. Handles '10.0.0.5:445', '[::1]:6379', 'fe80::1%eth0',
    and a bare IPv6 such as '2001:db8::1' (whose last hextet must NOT be mistaken
    for a :port)."""
    if not value:
        return None
    value = str(value).strip()
    if value.startswith("["):
        candidate = value[1:].split("]")[0].split("%", 1)[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return None
    # Try the whole thing as a bare address first (IPv4 or IPv6, with or without a zone).
    candidate = value.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    # Only an IPv4-shaped 'addr:port' remains: strip a trailing all-digit port.
    head, sep, tail = candidate.rpartition(":")
    if sep and tail.isdigit():
        try:
            return str(ipaddress.ip_address(head))
        except ValueError:
            return None
    return None


def _same_subnet(a, b):
    """True if two IPv4/IPv6 addresses are on the same link (v4 /24, v6 /64)."""
    try:
        ia, ib = ipaddress.ip_address(a), ipaddress.ip_address(b)
    except ValueError:
        return False
    if ia.version != ib.version:
        return False
    prefix = 24 if ia.version == 4 else 64
    return (int(ia) >> (ia.max_prefixlen - prefix)) == (int(ib) >> (ib.max_prefixlen - prefix))


def build_topology(report, alerts, gateway_ips, local_ip):
    """Assemble a network topology graph from a scan report, IDS alerts and host facts.

    Nodes: scanned hosts (+ vendor/os/ports/findings), detected default gateway(s), and
    this machine. Edges: real observed flows from IDS alerts (source -> destination) plus
    a logical 'lan' link from each host to the gateway on its subnet. Pure (no I/O) so it
    is unit-testable. Never fabricates links: an edge only exists if the data shows it."""
    nodes = {}

    def add_node(ip, ntype, **fields):
        if not ip:
            return
        node = nodes.get(ip)
        if node is None:
            node = {"id": ip, "label": ip, "type": ntype, "mac": None, "vendor": None,
                    "os": None, "ports": [], "findings": 0, "max_severity": None}
            nodes[ip] = node
        if _NODE_TYPE_PRIORITY.get(ntype, 0) > _NODE_TYPE_PRIORITY.get(node["type"], 0):
            node["type"] = ntype
        for key, val in fields.items():
            if val not in (None, [], 0) and key in node:
                node[key] = val

    for host in (report or {}).get("hosts", []):
        ip = _topology_clean_ip(host.get("ip")) or host.get("ip")
        services = host.get("services") or {}
        ports = sorted(int(p) for p in services if str(p).isdigit())
        findings = host.get("findings") or []
        sevs = [f.get("severity") for f in findings if f.get("severity") in _SEVERITY_ORDER]
        max_sev = max(sevs, key=lambda s: _SEVERITY_ORDER[s]) if sevs else None
        add_node(ip, "host", mac=host.get("mac"), vendor=host.get("vendor"),
                 os=(host.get("os_guess") or {}).get("guess") if isinstance(host.get("os_guess"), dict) else None,
                 ports=ports, findings=len(findings), max_severity=max_sev)
    for gw in (gateway_ips or []):
        add_node(gw, "gateway")
    if local_ip:
        add_node(local_ip, "local")

    edges = []
    seen = set()
    for alert in (alerts or []):
        src = _topology_clean_ip(alert.get("source"))
        evidence = alert.get("evidence")
        dst = _topology_clean_ip(evidence.get("destination") if isinstance(evidence, dict) else None)
        if src and dst and src != dst:
            key = (src, dst)
            if key in seen:
                continue
            seen.add(key)
            add_node(src, "observed")
            add_node(dst, "observed")
            edges.append({"from": src, "to": dst, "kind": "observed",
                          "rule": alert.get("rule_id"), "severity": alert.get("severity")})

    gateways = [n["id"] for n in nodes.values() if n["type"] == "gateway"]
    if gateways:
        for node in nodes.values():
            if node["type"] == "gateway":
                continue
            match = next((gw for gw in gateways if _same_subnet(node["id"], gw)), None)
            if match is None and len(gateways) == 1:
                match = gateways[0]
            if match:
                key = (match, node["id"], "lan")
                if key not in seen:
                    seen.add(key)
                    edges.append({"from": match, "to": node["id"], "kind": "lan"})

    return {"nodes": list(nodes.values()), "edges": edges,
            "generated_at": time.time(),
            "summary": {"nodes": len(nodes), "edges": len(edges),
                        "hosts": sum(1 for n in nodes.values() if n["type"] == "host"),
                        "gateways": len(gateways),
                        "observed": sum(1 for e in edges if e["kind"] == "observed")}}


def diff_topology(current, baseline):
    """Annotate the current topology with what changed versus a saved baseline, and list
    removed nodes/edges that are no longer present. Returns the current graph with a
    'changes' block; a missing baseline marks everything as new (first view)."""
    for node in current["nodes"]:
        node["changed"] = None
    for edge in current["edges"]:
        edge["changed"] = None
    if not baseline:
        current["changes"] = {"has_baseline": False, "added_nodes": [], "removed_nodes": [],
                              "added_edges": [], "removed_edges": []}
        return current
    base_nodes = {n.get("id") for n in baseline.get("nodes", []) if n.get("id")}
    cur_nodes = {n["id"] for n in current["nodes"]}
    for node in current["nodes"]:
        node["changed"] = "added" if node["id"] not in base_nodes else None
    base_edges = {(e.get("from"), e.get("to"), e.get("kind")) for e in baseline.get("edges", [])}
    for edge in current["edges"]:
        edge["changed"] = "added" if (edge["from"], edge["to"], edge["kind"]) not in base_edges else None
    current["changes"] = {
        "has_baseline": True,
        "added_nodes": [n["id"] for n in current["nodes"] if n["changed"] == "added"],
        "removed_nodes": sorted(base_nodes - cur_nodes),
        "added_edges": [[e["from"], e["to"]] for e in current["edges"] if e["changed"] == "added"],
        "removed_edges": [[f, t] for (f, t, _k) in (base_edges - {(e["from"], e["to"], e["kind"]) for e in current["edges"]})],
    }
    return current


def _load_topology_baseline():
    try:
        value = json.loads(TOPOLOGY_BASELINE_FILE.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def _save_topology_baseline(topology):
    payload = {"saved_at": time.time(),
               "nodes": [{"id": n["id"], "type": n["type"]} for n in topology["nodes"]],
               "edges": [{"from": e["from"], "to": e["to"], "kind": e["kind"]} for e in topology["edges"]]}
    TOPOLOGY_BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temp = TOPOLOGY_BASELINE_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temp.replace(TOPOLOGY_BASELINE_FILE)
    return payload


def send_monitor_alert(report, changes):
    """Send optional alerts configured through environment variables."""
    summary = {
        "target": report.get("target", ""),
        "risk_score": report.get("risk_score", 0),
        "risk_level": report.get("risk_level", "NONE"),
        "hosts": len(report.get("hosts", [])),
        "findings": sum(len(host.get("findings", [])) for host in report.get("hosts", [])),
        "changes": changes or [],
    }
    webhook = os.environ.get("NETAUDIT_WEBHOOK_URL", "")
    if webhook and urllib.parse.urlparse(webhook).scheme in ("http", "https"):
        try:
            request = urllib.request.Request(
                webhook,
                data=json.dumps(summary, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "NetAudit-Monitor/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5):
                pass
        except Exception:
            update_state(message_key="log_webhook_failed")
    token = os.environ.get("NETAUDIT_TELEGRAM_TOKEN", "")
    chat_id = os.environ.get("NETAUDIT_TELEGRAM_CHAT_ID", "")
    if token and chat_id:
        text = (f"NetAudit alert: {summary['risk_level']} risk ({summary['risk_score']})\n"
                f"Target: {summary['target']}\nHosts: {summary['hosts']}\n"
                f"Findings: {summary['findings']}\nChanges: {len(summary['changes'])}")
        try:
            netaudit.send_telegram(token, chat_id, text)
        except Exception:
            update_state(message_key="log_telegram_failed")


def run_scan(options, job_id, cancel_event=None):
    cancel_event = cancel_event or CANCEL_EVENT
    netaudit.QUIET = True
    netaudit.USE_COLOR = False
    profile = profile_defaults(options.get("profile", "standard"))
    profile.update(sanitize_scan_options(options))
    # Never let a web request install packages on the server.
    profile["auto_install_tools"] = False
    profile.setdefault("targets", "")
    targets = parse_targets(profile["targets"])
    timeout = float(profile.get("timeout", 0.8))
    retries = int(profile.get("retries", 1))
    threads = int(profile.get("threads", 200))
    max_hosts = int(profile.get("max_hosts", 4096))
    max_hosts = None if max_hosts == 0 else max_hosts
    resolved_targets = [(target, netaudit.resolve_target(target)) for target in targets]
    total_count = sum(netaudit.target_host_count(resolved) for _, resolved in resolved_targets)
    if max_hosts is not None and total_count > max_hosts:
        raise I18nError("too_many_targets", count=total_count, max=max_hosts)
    if profile.get("audit"):
        # Validated before the scan starts. The size limit was just enforced above, so
        # this only checks the structure of the target list.
        security_audit.validate_scope(targets, None)
    all_targets = []
    for _, resolved in resolved_targets:
        all_targets.extend(netaudit.expand_target(resolved))

    ports = netaudit.parse_ports(profile.get("ports", "common"))
    ignore_global, ignore_host = netaudit.parse_ignore_spec(profile.get("ignore", ""))
    udp_ports = []
    if profile.get("udp"):
        udp_ports = sorted({int(item.strip()) for item in profile.get("udp_ports", "").split(",") if item.strip()})
    update_state(phase="discovery", progress=5, message_key="status_discovery",
                 message_params={"count": len(all_targets)}, job_id=job_id)
    if profile.get("skip_discovery"):
        alive = all_targets
        discovery_evidence = {ip: ["forced:skip-discovery"] for ip in alive}
    else:
        with ThreadPoolExecutor(max_workers=netaudit._worker_count(threads, len(all_targets))) as executor:
            discovery_results = list(executor.map(
                lambda ip: netaudit.discover_host(ip, timeout, retries, profile.get("discovery", "hybrid")), all_targets
            ))
        alive = [ip for ip, result in zip(all_targets, discovery_results) if result[0]]
        discovery_evidence = {ip: result[1] for ip, result in zip(all_targets, discovery_results) if result[0]}

    hosts = []
    for index, ip in enumerate(alive, start=1):
        if cancel_event.is_set():
            raise ScanCancelled("scan_cancelled")
        progress = 10 + int((index - 1) / max(1, len(alive)) * 70)
        update_state(phase="scanning", progress=progress,
                     message_key="status_scanning",
                     message_params={"ip": ip, "index": index, "total": len(alive)}, job_id=job_id)
        open_ports = netaudit.scan_ports(ip, ports, timeout, threads, retries)
        udp_results = (netaudit.scan_udp_results(ip, udp_ports, timeout, threads, retries)
                       if udp_ports else {})
        udp_details = {port: result["evidence"] for port, result in udp_results.items()
                       if result["state"] == "open"}
        udp_open = sorted(udp_details)
        services, findings, shares = netaudit.analyze_host(
            ip, open_ports, timeout,
            bool(profile.get("check_default_creds")),
            bool(profile.get("check_shares")),
            bool(profile.get("auto_install_tools")),
            bool(profile.get("check_upnp")),
        )
        for port in udp_open:
            if port not in netaudit.UDP_NAMES:
                continue
            protocol_probe = port in netaudit.UDP_PROBE_PORTS and netaudit.UDP_PROBE_PORTS[port] != b"\x00"
            confidence = "HIGH" if protocol_probe else "LOW"
            findings.append({
                "severity": "INFO",
                "port": port,
                "title": f"UDP {netaudit.UDP_NAMES[port]} responds",
                "fix": "Confirm this service should be reachable; restrict it if not",
                "confidence": confidence,
                "evidence": udp_details.get(port, "UDP response received"),
            })
        if ignore_global or ignore_host:
            findings = netaudit.apply_ignore_filter(findings, ip, ignore_global, ignore_host)
        host_entry = {"ip": ip, "services": services, "findings": findings,
                      "shares": shares, "udp_ports": udp_open, "udp_results": udp_results,
                      "discovery": discovery_evidence.get(ip, [])}
        if profile.get("mac_lookup"):
            mac = netaudit.get_mac_for_ip(ip)
            if mac:
                host_entry["mac"] = mac
                host_entry["vendor"] = netaudit.mac_vendor(mac)
        if profile.get("fingerprint_os"):
            os_guess = netaudit.os_fingerprint_ttl(ip, timeout, services)
            if os_guess:
                host_entry["os_guess"] = os_guess
        hosts.append(host_entry)

    report = {
        "job_id": job_id,
        "started": netaudit.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": ", ".join(targets),
        "scanned": len(all_targets),
        "hosts": hosts,
    }
    changes = []
    if profile.get("history"):
        history_file = profile.get("history_file", netaudit.HISTORY_FILE_DEFAULT)
        scope = netaudit.history_scope_key(targets)
        history = netaudit.load_history(history_file)
        changes = netaudit.diff_against_history(report, history, scope)
        netaudit.update_history(history, report, scope)
        netaudit.save_history(history_file, history)
    if profile.get("audit"):
        security_audit.audit_report(report, changes, netaudit.ignore_predicate(ignore_global, ignore_host))
    filter_report(report, profile.get("min_severity", "INFO"))
    enrich_risk(report)
    report["changes"] = changes
    update_state(phase="complete", progress=100, message_key="status_complete", job_id=job_id)
    return report


def job_view(job):
    return {key: value for key, value in job.items()
            if key not in ("cancel_event", "options", "report")}


def job_worker():
    while True:
        job_id, options, cancel_event = JOB_QUEUE.get()
        try:
            process_job(job_id, options, cancel_event)
        finally:
            JOB_QUEUE.task_done()


def process_job(job_id, options, cancel_event):
    """Run one queued scan job. Split out of job_worker so it can be exercised
    directly (without the infinite queue loop) in tests."""
    with JOB_LOCK:
        job = JOBS.get(job_id)
        if not job or job["status"] == "cancelled":
            return
        job["status"] = "running"
    set_active_job_id(job_id)
    # Reset the module-level fallback cancel flag at job start so a previously-set
    # (never-cleared) CANCEL_EVENT cannot instantly abort a fresh scan that runs via
    # the global default. Per-job cancel uses its own event.
    CANCEL_EVENT.clear()
    update_state(status="running", job_id=job_id, phase="starting", progress=0,
                 message_key="status_starting", report=None, error=None, log=[])
    try:
        report = run_scan(options, job_id, cancel_event)
        # Publish the finished report FIRST so the dashboard can render it the
        # moment the status flips to complete. History persistence and alert
        # webhooks are side-effects: they must never delay completion nor, if one
        # fails (e.g. a slow/unreachable webhook), downgrade a successful scan to
        # 'error' with the results hidden.
        with JOB_LOCK:
            job = JOBS.get(job_id)
            if job:
                job.update({"status": "complete", "report": report,
                            "completed": time.time()})
        update_state(status="complete", report=report,
                     risk_score=report.get("risk_score", 0), job_id=job_id)
        try:
            entry = record_history(report, options)
            with JOB_LOCK:
                job = JOBS.get(job_id)
                if job:
                    job["history_id"] = entry["id"]
            update_state(history_id=entry["id"], job_id=job_id)
        except Exception as error:
            _log_server_error("history update failed", error)
        try:
            send_monitor_alert(report, report.get("changes", []))
        except Exception as error:
            _log_server_error("monitor alert failed", error)
        try:
            # Feed the Vulnerability Management Center from the finished scan. Guarded so
            # a VMC problem can never downgrade a completed scan or hide its results.
            with VMC_LOCK:
                db = vuln_center.open_db(VMC_DB, check_same_thread=False)
                try:
                    vuln_center.ingest_scan(db, report, _vmc_advisories(), source="scan")
                finally:
                    db.close()
        except Exception as error:  # noqa: BLE001 - VMC ingest is a non-critical side-effect
            _log_server_error("vmc ingest failed", error)
    except ScanCancelled as error:
        with JOB_LOCK:
            job = JOBS.get(job_id)
            if job:
                job.update({"status": "cancelled", "error": None, "completed": time.time()})
        update_state(status="cancelled", phase="cancelled",
                     message_key=getattr(error, "key", "scan_cancelled"),
                     message_params=getattr(error, "params", {}),
                     error=None, report=None, job_id=job_id)
    except Exception as error:
        error_key = getattr(error, "key", None)
        error_params = getattr(error, "params", {}) or {}
        with JOB_LOCK:
            job = JOBS.get(job_id)
            if job:
                job.update({"status": "error", "error": str(error),
                            "error_key": error_key, "error_params": error_params,
                            "completed": time.time()})
        update_state(status="error", phase="error", message_key="status_error",
                     error=str(error), error_key=error_key, error_params=error_params,
                     report=None, job_id=job_id)
    finally:
        set_active_job_id(None)


def _prune_jobs_locked():
    """Drop the oldest finished jobs so JOBS cannot grow without bound. Caller
    must hold JOB_LOCK. Running/queued jobs are never removed. Each dropped job
    also releases its full report, which is the memory-heavy part."""
    if len(JOBS) <= MAX_JOBS:
        return
    finished = sorted((job for job in JOBS.values()
                       if job["status"] in ("complete", "cancelled", "error")),
                      key=lambda job: job.get("completed", job.get("created", 0)))
    for job in finished[: max(0, len(JOBS) - MAX_JOBS)]:
        job.pop("report", None)
        JOBS.pop(job["id"], None)


def start_scan(options):
    validate_scan_options(options)
    job_id = uuid.uuid4().hex
    record = {
        "id": job_id, "status": "queued", "created": time.time(),
        "phase": "queued", "progress": 0, "message": "Queued for scanning",
        "message_key": "status_queued", "message_params": {},
        "error": None, "history_id": None, "report": None,
        "options": dict(options), "cancel_event": threading.Event(),
    }
    with JOB_LOCK:
        JOBS[job_id] = record
        queue_position = sum(1 for item in JOBS.values() if item["status"] == "queued")
        record["queue_position"] = queue_position
        _prune_jobs_locked()
    JOB_QUEUE.put((job_id, options, record["cancel_event"]))
    with STATE_LOCK:
        if STATE["status"] not in ("running",):
            STATE.update({"status": "queued", "job_id": job_id, "phase": "queued",
                          "progress": 0, "message": "Queued for scanning",
                          "message_key": "status_queued", "message_params": {},
                          "report": None, "error": None, "log": [],
                          "queue_position": queue_position})
    return job_id


def sanitize_scan_options(options):
    """Keep only documented scan options; drop None values and unknown keys."""
    return {key: value for key, value in options.items()
            if key in SCAN_OPTION_KEYS and value is not None}


def _is_within(target, root):
    try:
        target_text = os.path.normcase(os.path.abspath(str(target)))
        root_text = os.path.normcase(os.path.abspath(str(root)))
        return os.path.commonpath([target_text, root_text]) == root_text
    except ValueError:  # e.g. different drives on Windows
        return False


def resolve_baseline_path(name):
    """Map a requested baseline *file name* to a path inside WEB_DATA_DIR."""
    name = DEFAULT_AGENT_BASELINE if name in (None, "") else name
    if not isinstance(name, str) or not BASELINE_NAME_RE.fullmatch(name):
        raise I18nError("baseline_invalid")
    WEB_DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(WEB_DATA_DIR, 0o700)
    except OSError:
        pass
    return str(WEB_DATA_DIR / name)


def resolve_integrity_paths(paths):
    """Validate paths for file-integrity hashing against the allowed roots."""
    if paths is None:
        paths = []
    if not isinstance(paths, list) or len(paths) > 10:
        raise I18nError("paths_list_limit")
    if not paths:
        return []
    roots = [Path(root).resolve() for root in INTEGRITY_ROOTS]
    if not roots:
        raise I18nError("integrity_roots_disabled")
    resolved = []
    for item in paths:
        if not isinstance(item, str) or not item or len(item) > 512 or "\x00" in item:
            raise I18nError("path_format")
        if not os.path.isabs(item):
            raise I18nError("path_absolute", path=item)
        target = Path(item).resolve()  # resolves symlinks and '..' before the check
        if not any(_is_within(target, root) for root in roots):
            raise I18nError("path_outside_roots", path=item)
        resolved.append(str(target))
    return resolved


# Port -> product name mapping lives in advanced_audit.LISTENER_PRODUCT (shared with
# the CLI path so both feed advisory matching the same way).


def services_from_endpoint(endpoint):
    """Build advisory-matchable service records from an endpoint audit snapshot."""
    snapshot = (endpoint or {}).get("snapshot", {}) if isinstance(endpoint, dict) else {}
    return advanced_audit.services_from_listeners(snapshot.get("listeners", []))


def previous_files_from_baseline(baseline_path):
    """Load the prior file-integrity snapshot so build_agent_report can diff.

    Reads the agent baseline JSON (written by agent_service) and returns its
    stored file list, or None when no baseline exists yet."""
    try:
        record = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    files = record.get("last_snapshot", {}).get("files")
    if files is None:
        files = record.get("file_integrity", {}).get("current")
    return files if isinstance(files, list) else None


def ids_apply_saved_rules():
    """Load rules saved through the dashboard into the live engine (Bug 3)."""
    try:
        db = ids_storage.open_store(IDS_DB)
        try:
            rules = ids_storage.list_rules(db)
        finally:
            db.close()
    except sqlite3.Error:
        return
    IDS_ENGINE.apply_rules(rules)


def build_csp(script_nonce=None):
    script_src = "script-src 'self'" + (f" 'nonce-{script_nonce}'" if script_nonce else "")
    return "; ".join([
        "default-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        script_src,
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ])


def session_cookie(value, max_age):
    parts = [f"{SESSION_COOKIE}={value}", "HttpOnly", "SameSite=Strict",
             f"Max-Age={max_age}", "Path=/"]
    if SECURE_COOKIES:
        parts.append("Secure")
    return "; ".join(parts)


def validate_scan_options(options):
    if not isinstance(options, dict):
        raise I18nError("scan_not_object")
    unknown = sorted(str(key) for key in options if key not in SCAN_OPTION_KEYS)
    if unknown:
        raise I18nError("scan_unknown_options", keys=", ".join(unknown[:5]))
    if options.get("min_severity", "INFO") not in SEVERITIES:
        raise I18nError("scan_min_severity")
    targets = options.get("targets", "")
    if not isinstance(targets, str) or not targets.strip() or len(targets) > 4096:
        raise I18nError("scan_targets")
    if options.get("profile", "standard") not in ("quick", "standard", "deep"):
        raise I18nError("scan_profile")
    if options.get("discovery", "hybrid") not in ("tcp", "hybrid", "thorough"):
        raise I18nError("scan_discovery")
    for key, low, high in (("timeout", 0.05, 30.0), ("retries", 0, 3),
                           ("threads", 1, netaudit.MAX_SCAN_THREADS),
                           ("max_hosts", 1, 100000)):
        if key in options:
            try:
                value = float(options[key]) if key == "timeout" else int(options[key])
            except (TypeError, ValueError):
                raise I18nError("scan_invalid_value", key=key)
            if not low <= value <= high:
                raise I18nError("scan_range", key=key, low=low, high=high)
    for key, limit in (("ports", 10000), ("udp_ports", 2000), ("ignore", 4096)):
        value = options.get(key, "")
        if not isinstance(value, str) or len(value) > limit:
            raise I18nError("scan_too_long", key=key)
    # Validate ports/udp_ports through the scanner's own parser so named presets
    # ("common", "all") and ranges ("1-1024") are accepted exactly as the CLI accepts
    # them. A hand-rolled numeric-only check here previously rejected the form's default
    # ports=common with a 400. PortSpecError (a ValueError subclass) is surfaced as a
    # clean 400 message.
    for key in ("ports", "udp_ports"):
        spec = options.get(key, "")
        if not spec:
            continue
        try:
            netaudit.parse_ports(str(spec))
        except netaudit.PortSpecError as exc:
            raise I18nError("scan_ports_error", key=key, exc=str(exc))
    for key in ("udp", "check_shares", "check_upnp", "fingerprint_os", "mac_lookup",
                "check_default_creds", "history", "skip_discovery", "audit"):
        if key in options and not isinstance(options[key], bool):
            raise I18nError("scan_bool", key=key)


# Seconds a client may stay silent - while sending its request line, headers or
# body, or while completing a TLS handshake - before the connection is dropped.
# Without it, one client that connects and then sends nothing (or a half
# request) would hold a worker thread forever, and enough of them exhaust the
# server (slowloris). Scans run in a background worker, so this never
# interrupts a long-running scan, only idle sockets.
REQUEST_TIMEOUT = 15
TLS_HANDSHAKE_TIMEOUT = 10
# Upper bound on simultaneously handled connections. A slowloris-style client that
# dribbles bytes keeps its worker thread alive up to REQUEST_TIMEOUT regardless of
# the socket timeout; capping concurrency stops that from exhausting the whole
# server. This is a backstop, not a substitute for a TLS-terminating reverse proxy
# (nginx/Caddy) in front of the dashboard on any network you do not fully trust.
MAX_CONCURRENT_CONNECTIONS = 128


def _dashboard_display_host(host, detected_ip):
    """Human-friendly address to show in the startup banner.

    When bound to all interfaces (0.0.0.0 / :: / empty), a raw 0.0.0.0 is not
    something a teammate can type into a browser; show the machine's detected
    LAN address instead. Any explicit host is returned unchanged.
    """
    if host in ("0.0.0.0", "::", "") and detected_ip:
        return detected_ip
    return host


class DashboardServer(ThreadingHTTPServer):
    """
    ThreadingHTTPServer that can speak HTTPS without a blocking handshake.

    Wrapping the *listening* socket in TLS makes accept() perform the handshake
    on the single thread that accepts connections, so one client that connects
    and then stalls would block every other client. Here accept() only accepts
    the TCP connection; the TLS handshake happens in the per-connection worker
    thread, under a timeout.
    """
    daemon_threads = True
    # Listen backlog: how many completed-but-not-yet-accepted connections the OS
    # queues. Kept modest so a flood cannot pile up unbounded before the cap rejects.
    request_queue_size = 64

    def __init__(self, server_address, handler_class, ssl_context=None):
        self.ssl_context = ssl_context
        self._active_connections = 0
        self._conn_lock = threading.Lock()
        super().__init__(server_address, handler_class)

    def verify_request(self, request, client_address):
        # Reject (and immediately close) beyond the cap instead of spawning a thread.
        with self._conn_lock:
            if self._active_connections >= MAX_CONCURRENT_CONNECTIONS:
                return False
            self._active_connections += 1
        try:
            request._netaudit_counted = True
        except (AttributeError, TypeError):
            pass  # a socket type that rejects attributes: fall back to no per-conn release
        return True

    def shutdown_request(self, request):
        if getattr(request, "_netaudit_counted", False):
            with self._conn_lock:
                self._active_connections -= 1
            try:
                request._netaudit_counted = False
            except (AttributeError, TypeError):
                pass
        super().shutdown_request(request)

    def finish_request(self, request, client_address):
        if self.ssl_context is None:
            return super().finish_request(request, client_address)
        try:
            request.settimeout(TLS_HANDSHAKE_TIMEOUT)
            secured = self.ssl_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # failed or stalled handshake: drop just this connection
        try:
            super().finish_request(secured, client_address)
        finally:
            try:
                secured.close()
            except OSError:
                pass

    def handle_error(self, request, client_address):
        # Override socketserver's default (which prints a full traceback for any error).
        # Client-aborted connections are routine here (browser refresh, keep-alive close,
        # test clients) and must not spam the log; only surface genuinely unexpected
        # errors, and then concisely.
        exc = sys.exc_info()[1]
        if isinstance(exc, _BENIGN_SOCKET_ERRORS):
            return
        if isinstance(exc, OSError) and getattr(exc, "errno", None) in _BENIGN_SOCKET_ERRNOS:
            return
        _log_server_error("dashboard request error", exc)


class MonitorHandler(BaseHTTPRequestHandler):
    server_version = "NetAuditWeb/1.0"
    # HTTP/1.1 keep-alive: the dashboard polls /api/status ~1.2/s, and with HTTP/1.0
    # every poll opened a fresh TCP connection + worker thread (and a TIME_WAIT). During
    # a scan that churn made the server slow to accept a reload. Every response here
    # sets Content-Length, so persistent connections are safe; idle sockets still close
    # after REQUEST_TIMEOUT.
    protocol_version = "HTTP/1.1"
    # StreamRequestHandler applies this to the socket, so reads of the request
    # line, headers and body all time out (see REQUEST_TIMEOUT).
    timeout = REQUEST_TIMEOUT

    def log_message(self, format_string, *args):
        return

    def send_json(self, payload, status=200, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_security_headers(self, script_nonce=None):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", build_csp(script_nonce))
        self.send_header("Cache-Control", "no-store")

    def version_string(self):
        # BaseHTTPRequestHandler would put "Python/3.x" in the Server header; that is
        # an unnecessary disclosure. Report only the app.
        return "netaudit-dashboard"

    def send_error(self, code, message=None, explain=None):
        # Default send_error emits an HTML page that reflects `message` (a possible
        # injection surface) and carries no security headers. Send a plain-text body
        # with the same security headers as normal responses instead.
        try:
            short, _long = self.responses[code]
        except KeyError:
            short = "Error"
        if message is None:
            message = short
        body = f"Error {code}: {message}".encode("utf-8")
        self.send_response(code)
        self.send_security_headers()
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and code not in (204, 304):
            try:
                self.wfile.write(body)
            except OSError:
                pass

    def authenticated(self):
        return session_from_request(self) is not None

    def require_auth(self, write=False, role="viewer", allow_pending_change=False):
        if self.authenticated():
            token = session_from_request(self)
            # A session with a must-change password can ONLY reach the routes
            # that pass allow_pending_change=True (currently just
            # /api/change-password). Previously must_change_password was
            # returned in API responses but never actually enforced here, so
            # a session could do anything - including leaving the bootstrap
            # temporary password in place indefinitely - without ever being
            # forced to change it.
            if auth_requires_change() and not allow_pending_change:
                self.send_json({"error": localize("password_change_required", request_lang(self)),
                                "must_change_password": True}, 403)
                return False
            if write:
                # Fail CLOSED. The old one-liner `header != session_csrf_token(token)`
                # passed when BOTH sides were None (session expired between the auth
                # check and this line, or a session without a csrf key): None != None
                # is False, so the request skipped the CSRF gate entirely.
                expected = session_csrf_token(token)
                provided = self.headers.get("X-CSRF-Token")
                if (not expected or not provided
                        or not hmac.compare_digest(str(provided), str(expected))):
                    self.send_json({"error": localize("csrf_required", request_lang(self))}, 403)
                    return False
            if role == "admin" and session_role(token) != "admin":
                self.send_json({"error": localize("admin_required", request_lang(self))}, 403)
                return False
            return True
        self.send_json({"error": localize("auth_required", request_lang(self)),
                        "authenticated": False}, 401)
        return False

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            # Unreadable Content-Length: we cannot know how many body bytes follow, so
            # tear the connection down rather than leave the body to be parsed as the
            # next pipelined request (HTTP/1.1 keep-alive request smuggling).
            self.close_connection = True
            raise I18nError("body_content_length")
        if length < 0 or length > MAX_BODY_BYTES:
            # Rejecting without consuming the body would desync a keep-alive connection
            # (an nginx-upstream pool could then serve the leftover bytes to another
            # client). Close the connection so the partial/oversize body is discarded.
            self.close_connection = True
            raise I18nError("body_too_large")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def client_error(self, error, status=400):
        """Send a client-safe error response.

        Deliberate validation errors are localized to the viewer's language: an
        ``I18nError`` carries a catalog key, and any other ``ValueError`` is shown
        as written (both with the caller's status, 400 by default). Any other
        exception is an unexpected server-side fault: it is logged in full to
        stderr and reported as 500 (not 400), so the client can tell "my request was
        bad" from "the server hit a bug" - and internal paths/tracebacks never reach
        the browser."""
        if isinstance(error, I18nError):
            self.send_json({"error": localize(error.key, request_lang(self), **error.params)}, status)
        elif isinstance(error, ValueError):
            self.send_json({"error": str(error)}, status)
        else:
            _log_server_error("unhandled request error", error)
            self.send_json({"error": localize("internal_error", request_lang(self))}, 500)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            nonce = secrets.token_urlsafe(16)
            page = (WEB_ROOT / "index.html").read_text(encoding="utf-8")
            content = page.replace("__CSP_NONCE__", nonce).encode("utf-8")
            self.send_response(200)
            self.send_security_headers(script_nonce=nonce)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return
        if parsed.path == "/api/me":
            token = session_from_request(self)
            # Return the CSRF token for the active session so the dashboard can
            # restore it after a page reload. Without this, csrfToken was only set
            # by login() and every write endpoint 403'd after a refresh until the
            # user logged in again.
            payload = {"authenticated": token is not None,
                       "must_change_password": auth_requires_change()}
            if token is not None:
                payload["csrf_token"] = session_csrf_token(token)
            self.send_json(payload)
            return
        if not self.require_auth():
            return
        if parsed.path == "/api/status":
            with STATE_LOCK:
                status = {key: value for key, value in STATE.items() if key != "report"}
            with JOB_LOCK:
                status["queue_size"] = sum(1 for job in JOBS.values() if job["status"] == "queued")
            # Render UI text in the VIEWER's language (the banner/log follow the toggle
            # live), then drop the internal key/params fields from the response.
            lang = request_lang(self)
            mkey = status.pop("message_key", None)
            mparams = status.pop("message_params", None) or {}
            if mkey:
                status["message"] = localize(mkey, lang, **mparams)
            ekey = status.pop("error_key", None)
            eparams = status.pop("error_params", None) or {}
            if ekey:
                status["error"] = localize(ekey, lang, **eparams)
            status["log"] = [
                localize(entry["key"], lang, **(entry.get("params") or {}))
                if isinstance(entry, dict) and "key" in entry
                else (entry.get("text") if isinstance(entry, dict) else entry)
                for entry in (status.get("log") or [])
            ]
            self.send_json(status)
            return
        if parsed.path == "/api/jobs":
            with JOB_LOCK:
                jobs = [job_view(job) for job in sorted(
                    JOBS.values(), key=lambda item: item["created"], reverse=True
                )[:50]]
            self.send_json({"jobs": jobs})
            return
        if parsed.path == "/api/history":
            with STATE_LOCK:
                history = [{key: value for key, value in entry.items() if key != "report"}
                           for entry in HISTORY]
            self.send_json({"history": history})
            return
        if parsed.path == "/api/history/report":
            history_id = parse_qs(parsed.query).get("id", [""])[0]
            with STATE_LOCK:
                entry = next((item for item in HISTORY if item.get("id") == history_id), None)
            if not entry or "report" not in entry:
                self.send_json({"error": localize("history_not_found", request_lang(self))}, 404)
            else:
                self.send_json({"report": entry["report"]})
            return
        if parsed.path == "/api/audit":
            query = parse_qs(parsed.query)
            try:
                limit = int(query.get("limit", ["300"])[0])
                offset = int(query.get("offset", ["0"])[0])
            except ValueError:
                limit, offset = 300, 0
            self.send_json(read_audit(limit=limit, offset=offset,
                                       event=query.get("event", [""])[0] or None,
                                       ip=query.get("ip", [""])[0] or None))
            return
        if parsed.path == "/api/ids/alerts":
            db = ids_storage.open_store(IDS_DB)
            try:
                self.send_json({"alerts": ids_storage.list_alerts(db)})
            finally:
                db.close()
            return
        if parsed.path == "/api/ids/rules":
            db = ids_storage.open_store(IDS_DB)
            try:
                self.send_json({"rules": ids_storage.list_rules(db)})
            finally:
                db.close()
            return
        if parsed.path == "/api/ids/summary":
            db = ids_storage.open_store(IDS_DB)
            try:
                # Aggregate in SQL over the whole log, not just the latest page, so the
                # counts stay correct once alerts exceed the display limit.
                severity = ids_storage.severity_summary(db)
                total = ids_storage.count_alerts(db)
            finally:
                db.close()
            with IDS_LOCK:
                capture_running = bool(IDS_AGENT and IDS_AGENT.thread and IDS_AGENT.thread.is_alive())
                # Read the engine snapshot under the SAME lock the capture thread
                # holds while mutating it, so a summary never sees a torn structure.
                engine_state = IDS_ENGINE.export_state() if IDS_ENGINE else {}
            self.send_json({"alerts": total, "severity": severity,
                            "capture_running": capture_running,
                            "engine": engine_state})
            return
        if parsed.path == "/api/report":
            with STATE_LOCK:
                report = STATE["report"]
            self.send_json({"report": report})
            return
        if parsed.path == "/api/topology":
            with STATE_LOCK:
                report = STATE["report"]
            alerts = []
            try:
                db = ids_storage.open_store(IDS_DB)
                try:
                    alerts = ids_storage.list_alerts(db, 1000)
                finally:
                    db.close()
            except Exception as error:  # noqa: BLE001 - topology must still render without IDS
                _log_server_error("topology alert read failed", error)
            try:
                gateways = sorted(firewall_adapters._default_gateways())
            except Exception:  # noqa: BLE001
                gateways = []
            try:
                local_ip = netaudit.detect_local_ip()
            except Exception:  # noqa: BLE001
                local_ip = None
            topology = build_topology(report, alerts, gateways, local_ip)
            topology = diff_topology(topology, _load_topology_baseline())
            self.send_json({"topology": topology})
            return
        if parsed.path == "/api/traffic":
            # Only the SAMPLING is guarded. send_json is called OUTSIDE the try so a
            # client-aborted connection (browser cancels a superseded poll) surfaces as a
            # benign socket error in handle_error and is silenced, instead of being
            # mislabeled "traffic sample failed" and spamming the console.
            try:
                point = build_traffic_point()
            except Exception as error:  # noqa: BLE001 - traffic must never take down the dashboard
                if isinstance(error, _BENIGN_SOCKET_ERRORS) or (
                        isinstance(error, OSError) and getattr(error, "errno", None) in _BENIGN_SOCKET_ERRNOS):
                    return
                _log_server_error("traffic sample failed", error)
                point = {"available": False, "source": None, "current": None,
                         "series": [], "totals": {}, "connections": None, "interfaces": []}
            self.send_json(point)
            return
        if parsed.path == "/api/vmc":
            # Vulnerability Management Center roll-up. Read-only; send_json is outside the
            # try so a client-aborted poll is silenced as a benign socket error.
            try:
                with VMC_LOCK:
                    db = vuln_center.open_db(VMC_DB, check_same_thread=False)
                    try:
                        data = vuln_center.overview(db)
                    finally:
                        db.close()
            except Exception as error:  # noqa: BLE001 - VMC must never take down the dashboard
                if isinstance(error, _BENIGN_SOCKET_ERRORS) or (
                        isinstance(error, OSError) and getattr(error, "errno", None) in _BENIGN_SOCKET_ERRNOS):
                    return
                _log_server_error("vmc overview failed", error)
                data = {"summary": {"assets": 0, "open_vulns": 0, "by_severity": {},
                                    "critical_assets": 0, "top_risk": []},
                        "assets": [], "remediation": {}, "overdue": 0}
            data["statuses"] = vuln_center.list_statuses()
            self.send_json(data)
            return
        if parsed.path == "/api/vmc/asset":
            asset_id = parse_qs(parsed.query).get("id", [""])[0]
            detail = None
            if asset_id:
                try:
                    with VMC_LOCK:
                        db = vuln_center.open_db(VMC_DB, check_same_thread=False)
                        try:
                            detail = vuln_center.asset_detail(db, asset_id)
                        finally:
                            db.close()
                except Exception as error:  # noqa: BLE001
                    _log_server_error("vmc asset detail failed", error)
            if detail is None:
                self.send_json({"error": localize("vmc_asset_not_found", request_lang(self))}, 404)
                return
            self.send_json({"detail": detail})
            return
        if parsed.path == "/api/export":
            with STATE_LOCK:
                report = STATE["report"]
            if not report:
                self.send_json({"error": localize("export_not_ready", request_lang(self))}, 404)
                return
            export_format = parse_qs(parsed.query).get("format", ["json"])[0]
            if export_format == "json":
                body = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
                content_type, filename = "application/json", "netaudit-report.json"
            elif export_format == "csv":
                import io
                buffer = io.StringIO()
                fields = ["host", "port", "service", "severity", "confidence", "title", "evidence", "fix"]
                writer = __import__("csv").DictWriter(buffer, fieldnames=fields)
                writer.writeheader()
                writer.writerows({k: netaudit.csv_safe(v) for k, v in row.items()}
                                 for row in netaudit.iter_report_findings(report))
                body, content_type, filename = buffer.getvalue().encode("utf-8-sig"), "text/csv", "netaudit-report.csv"
            elif export_format == "sarif":
                import tempfile
                with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as temporary:
                    temporary_path = temporary.name
                try:
                    netaudit.build_sarif_report(report, temporary_path)
                    body = Path(temporary_path).read_bytes()
                finally:
                    Path(temporary_path).unlink(missing_ok=True)
                content_type, filename = "application/sarif+json", "netaudit.sarif"
            elif export_format in ("pdf", "map"):
                import tempfile
                suffix = ".pdf" if export_format == "pdf" else ".html"
                with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as temporary:
                    temporary_path = temporary.name
                try:
                    if export_format == "pdf":
                        if not netaudit._ensure_reportlab(False):
                            self.send_json({"error": localize("export_pdf_missing", request_lang(self))}, 503)
                            return
                        netaudit.build_pdf_report(report, temporary_path)
                        content_type, filename = "application/pdf", "netaudit-report.pdf"
                    else:
                        netaudit.build_html_map(report, temporary_path)
                        content_type, filename = "text/html; charset=utf-8", "netaudit-hosts.html"
                    body = Path(temporary_path).read_bytes()
                finally:
                    Path(temporary_path).unlink(missing_ok=True)
            else:
                self.send_json({"error": localize("export_format_unsupported", request_lang(self))}, 400)
                return
            self.send_response(200)
            self.send_security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def do_POST(self):
        # Parse once and compare on parsed.path everywhere. Previously the first few
        # POST routes matched the RAW self.path (which still carries the query string),
        # so e.g. POST /api/login?x=1 fell through to 404 while other routes used
        # parsed.path - an inconsistent, overlapping matching.
        parsed = urlparse(self.path)
        if parsed.path == "/api/login":
            try:
                client_ip = self.client_address[0]
                if not login_allowed(client_ip):
                    audit_event(self, "login", result="rate-limited")
                    self.send_json({"error": localize("login_rate_limited", request_lang(self))}, 429,
                                   headers={"Retry-After": str(LOGIN_WINDOW)})
                    return
                payload = self.read_json()
                password = str(payload.get("password", ""))
                if not verify_web_password(password):
                    record_login_attempt(client_ip)
                    audit_event(self, "login", result="failure")
                    self.send_json({"error": localize("login_invalid", request_lang(self))}, 401)
                    return
                record_login_attempt(client_ip, success=True)
                token = uuid.uuid4().hex + uuid.uuid4().hex
                with SESSION_LOCK:
                    SESSIONS[token] = {"created": time.time(), "csrf": secrets.token_urlsafe(24), "role": "admin"}
                _purge_expired_state()
                audit_event(self, "login", result="success", token=token)
                self.send_json({"ok": True, "must_change_password": auth_requires_change(),
                                "csrf_token": session_csrf_token(token), "role": "admin"}, headers={
                    "Set-Cookie": session_cookie(token, SESSION_TTL)
                })
            except Exception:
                self.send_json({"error": localize("login_invalid_request", request_lang(self))}, 400)
            return
        if parsed.path == "/api/change-password":
            if not self.require_auth(write=True, role="admin", allow_pending_change=True):
                return
            try:
                payload = self.read_json()
                current = str(payload.get("current_password", ""))
                new_password = str(payload.get("new_password", ""))
                # Capture the acting session BEFORE change_web_password() invalidates
                # every session, so the success audit row keeps its admin#<fingerprint>
                # attribution instead of degrading to "anonymous".
                actor_token = session_from_request(self)
                change_web_password(current, new_password)
                audit_event(self, "password-change", result="success", token=actor_token,
                            detail="all sessions invalidated")
                self.send_json({"ok": True, "must_change_password": False})
            except Exception as error:
                audit_event(self, "password-change", result="failure")
                self.client_error(error)
            return
        if parsed.path == "/api/logout":
            token = session_from_request(self)
            if token:
                with SESSION_LOCK:
                    SESSIONS.pop(token, None)
            audit_event(self, "logout", result="success")
            self.send_json({"ok": True}, headers={
                "Set-Cookie": session_cookie("", 0)
            })
            return
        if not self.require_auth(write=True):
            return
        if parsed.path == "/api/history/delete":
            try:
                body = self.read_json()
                if not isinstance(body, dict):
                    raise I18nError("body_not_object")
                delete_all = bool(body.get("all"))
                raw_ids = body.get("ids") or []
                if not isinstance(raw_ids, list):
                    raise I18nError("ids_must_be_list")
                ids = [str(x) for x in raw_ids if x][:100]
                removed = delete_history(ids=ids, delete_all=delete_all)
                scope = "all" if delete_all else (str(len(ids)) + " selected")
                audit_event(self, "history-delete", result="success",
                            detail="%d removed (%s)" % (removed, scope))
                self.send_json({"ok": True, "deleted": removed})
            except Exception as error:
                audit_event(self, "history-delete", result="failure")
                self.client_error(error)
            return
        if parsed.path == "/api/cancel":
            requested_id = parse_qs(parsed.query).get("id", [""])[0]
            target_id = requested_id or get_active_job_id()
            with JOB_LOCK:
                job = JOBS.get(target_id)
                if not job or job["status"] not in ("queued", "running"):
                    self.send_json({"error": localize("cancel_no_active", request_lang(self))}, 409)
                    return
                job["cancel_event"].set()
                if job["status"] == "queued":
                    job["status"] = "cancelled"
                    job["phase"] = "cancelled"
                    job["message"] = "Scan cancelled before it ran"
                    job["message_key"] = "scan_cancelled_before_run"
                    job["message_params"] = {}
            # Re-read under the lock rather than trusting the earlier value, which the
            # worker may have changed while the cancel was being processed.
            if target_id == get_active_job_id():
                update_state(message_key="status_cancel_requested", job_id=target_id)
            self.send_json({"ok": True, "job_id": target_id})
            return
        if parsed.path == "/api/endpoint-audit":
            try:
                payload = self.read_json()
                paths = payload.get("integrity_paths", []) if isinstance(payload, dict) else []
                paths = resolve_integrity_paths(paths)
                endpoint = endpoint_audit.audit_local_endpoint()
                files = advanced_audit.snapshot_files(paths) if paths else []
                # Connect the previously-inert advisory + file-diff inputs: real
                # detected services, and the prior baseline for file_integrity.diff.
                services = services_from_endpoint(endpoint)
                previous_files = previous_files_from_baseline(str(WEB_DATA_DIR / DEFAULT_AGENT_BASELINE))
                # Feed the OSV cache (if the operator ran /api/cve/update) into the same
                # matcher as the CLI. Without this, downloaded advisories were stored but
                # never compared against detected services.
                osv_advisories = cve_database.as_matchable_advisories(
                    cve_database.load_database(CVE_CACHE_FILE))
                result = advanced_audit.build_agent_report(
                    endpoint, files=files, previous_files=previous_files, services=services,
                    advisories=osv_advisories)
                self.send_json({"result": result})
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path == "/api/ids/rules":
            try:
                rule = self.read_json()
                if not isinstance(rule, dict) or not rule.get("rule_id"):
                    raise I18nError("rule_id_required")
                db = ids_storage.open_store(IDS_DB)
                try:
                    ids_storage.upsert_rule(db, rule)
                finally:
                    db.close()
                # Make the saved rule take effect now, not only on next restart.
                ids_apply_saved_rules()
                audit_event(self, "ids-rule-save", result="success",
                          detail=rule.get("rule_id"))
                self.send_json({"ok": True})
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path == "/api/ids/alert-status":
            # Triage an alert (Needs Review / Acknowledged / Dismissed). The status token
            # is validated before touching the store, and a missing id is a clean 400.
            try:
                body = self.read_json()
                if not isinstance(body, dict) or not body.get("id"):
                    raise I18nError("alert_id_required")
                status = str(body.get("status", ""))
                if status not in ids_storage.ALERT_STATUSES:
                    raise I18nError("alert_status_invalid")
                db = ids_storage.open_store(IDS_DB)
                try:
                    updated = ids_storage.set_alert_status(db, body["id"], status)
                finally:
                    db.close()
                if not updated:
                    raise I18nError("alert_not_found")
                audit_event(self, "ids-alert-status", result="success",
                          detail=f"{body['id']}:{status}")
                self.send_json({"ok": True, "id": body["id"], "status": status})
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path == "/api/vmc/remediate":
            # Move a vulnerability through the remediation lifecycle. The status token is
            # validated by vuln_center/vuln_remediation; an unknown vuln row or bad status
            # is a clean 400, never a silent no-op. Every accepted change is logged.
            try:
                body = self.read_json()
                if not isinstance(body, dict):
                    raise I18nError("vmc_remediate_required")
                asset_id = str(body.get("asset_id", ""))
                cve = str(body.get("cve", ""))
                product = str(body.get("product", ""))
                status = str(body.get("status", ""))
                if not asset_id or not cve or not status:
                    raise I18nError("vmc_remediate_required")
                actor = str(body.get("actor", "")) or "operator"
                note = str(body.get("note", ""))[:500]
                with VMC_LOCK:
                    db = vuln_center.open_db(VMC_DB, check_same_thread=False)
                    try:
                        updated = vuln_center.set_remediation(db, asset_id, cve, product,
                                                              status, actor=actor, note=note)
                    finally:
                        db.close()
                if not updated:
                    raise I18nError("vmc_remediate_invalid")
                audit_event(self, "vmc-remediate", result="success",
                          detail=f"{asset_id}:{cve}:{status}")
                self.send_json({"ok": True, "asset_id": asset_id, "cve": cve, "status": status})
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path == "/api/topology/save":
            # Snapshot the CURRENT topology as the trusted baseline, so the next view
            # highlights what appeared/disappeared since now (mirrors --rebase-integrity).
            with STATE_LOCK:
                report = STATE["report"]
            alerts = []
            try:
                db = ids_storage.open_store(IDS_DB)
                try:
                    alerts = ids_storage.list_alerts(db, 1000)
                finally:
                    db.close()
            except Exception:  # noqa: BLE001
                alerts = []
            try:
                gateways = sorted(firewall_adapters._default_gateways())
            except Exception:  # noqa: BLE001
                gateways = []
            try:
                local_ip = netaudit.detect_local_ip()
            except Exception:  # noqa: BLE001
                local_ip = None
            topology = build_topology(report, alerts, gateways, local_ip)
            saved = _save_topology_baseline(topology)
            audit_event(self, "topology-save", result="success",
                      detail=f"{len(saved['nodes'])} nodes")
            self.send_json({"ok": True, "nodes": len(saved["nodes"]), "edges": len(saved["edges"])})
            return
        if parsed.path == "/api/ids/start":
            # Read + validate the body FIRST, so bad input returns a clean 400
            # instead of raising mid-lock and dropping the connection with no reply.
            try:
                body = self.read_json()
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            interface = body.get("interface")
            if interface is not None and not isinstance(interface, str):
                self.send_json({"error": localize("ids_interface_type", request_lang(self))}, 400)
                return
            try:
                count = int(body.get("count", 0))
            except (TypeError, ValueError):
                self.send_json({"error": localize("ids_count_int", request_lang(self))}, 400)
                return
            if not 0 <= count <= 100000:
                self.send_json({"error": localize("ids_count_range", request_lang(self))}, 400)
                return
            with IDS_LOCK:
                if IDS_AGENT is None:
                    self.send_json({"error": localize("ids_not_initialised", request_lang(self))}, 503)
                    return
                if IDS_AGENT.thread and IDS_AGENT.thread.is_alive():
                    self.send_json({"ok": True, "already_running": True})
                    return
                if not packet_capture.scapy_available():
                    self.send_json({"error": localize("ids_capture_unavailable", request_lang(self))}, 503)
                    return
                ids_apply_saved_rules()
                IDS_AGENT.start(interface=interface, count=count)
            audit_event(self, "ids-start", result="success", detail=interface)
            self.send_json({"ok": True, "mode": IDS_ENGINE.mode})
            return
        if parsed.path == "/api/ids/stop":
            with IDS_LOCK:
                if IDS_AGENT is not None:
                    IDS_AGENT.stop()
            audit_event(self, "ids-stop", result="success")
            self.send_json({"ok": True})
            return
        if parsed.path == "/api/agent/snapshot":
            try:
                payload = self.read_json()
                if not isinstance(payload, dict):
                    raise I18nError("snapshot_not_object")
                baseline = resolve_baseline_path(payload.get("baseline"))
                paths = resolve_integrity_paths(payload.get("paths", []))
                result = agent_service.run_once(baseline, paths)
                self.send_json({"result": result})
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path == "/api/cve/update":
            try:
                payload = self.read_json()
                package = str(payload.get("package", "")).strip()
                ecosystem = str(payload.get("ecosystem", "PyPI")).strip()
                # Allowlist the OSV ecosystems we actually support instead of passing an
                # arbitrary client string into the update logic / outbound request.
                if ecosystem not in CVE_ECOSYSTEMS:
                    raise I18nError("ecosystem_unsupported", list=", ".join(sorted(CVE_ECOSYSTEMS)))
                if "database" in payload:
                    raise I18nError("cve_db_locked")
                WEB_DATA_DIR.mkdir(parents=True, exist_ok=True)
                database = str(CVE_CACHE_FILE)
                result = cve_database.update_osv(database, package, ecosystem)
                matchable = cve_database.as_matchable_advisories(result)
                self.send_json({"updated_at": result.get("updated_at"), "source": result.get("source"),
                                "advisories": len(result.get("advisories", [])),
                                "matchable": len(matchable)})
            except OSError:
                # URLError / TimeoutError / ConnectionError are all OSError: this is a
                # network problem reaching OSV, not a bug - say so instead of "Internal error".
                self.send_json({"error": localize("cve_unreachable", request_lang(self))}, 502)
            except Exception as error:
                self.client_error(error)
            return
        if parsed.path != "/api/scan":
            self.send_json({"error": localize("not_found", request_lang(self))}, 404)
            return
        try:
            options = self.read_json()
            validate_scan_options(options)
            job_id = start_scan(options)
            audit_event(self, "scan-start", result="accepted",
                      detail=options.get("targets"))
            self.send_json({"job_id": job_id}, 202)
        except RuntimeError as error:
            self.send_json({"error": str(error)}, 409)
        except Exception as error:
            self.client_error(error)


def main():
    global SECURE_COOKIES, INTEGRITY_ROOTS, IDS_AGENT
    parser = argparse.ArgumentParser(
        prog="netaudit-web",
        description=(
            "NetAudit - authenticated local web dashboard.\n\n"
            "WHAT IT IS\n"
            "  A single-file, password-protected web UI for running scans and\n"
            "  audits, browsing history, exporting reports and (optionally) the\n"
            "  experimental IDS capture. Binds to 127.0.0.1 by default.\n\n"
            "QUICK START\n"
            "  netaudit-web --set-password    set the login password, then exit\n"
            "  netaudit-web                   start the dashboard on :8765\n\n"
            "SECURITY\n"
            "  Credentials are PBKDF2-hashed; changing the password invalidates\n"
            "  all sessions. For anything beyond localhost, put a reverse proxy\n"
            "  (TLS) in front, or pass --certfile/--keyfile for direct HTTPS."
        ),
        epilog="Exports: JSON/CSV/SARIF/PDF/HTML. Full docs: https://github.com/AMG-ir/netaudit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {netaudit.VERSION}",
                        help="show the version and exit")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address; keep 127.0.0.1 for local-only access, or use 0.0.0.0 on a trusted LAN")
    parser.add_argument("--port", type=int, default=8765,
                        help="web port (default: 8765)")
    parser.add_argument("--set-password", action="store_true",
                        help="set or replace the local web password, then exit")
    parser.add_argument("--certfile", help="TLS certificate PEM file (enables HTTPS with --keyfile)")
    parser.add_argument("--keyfile", help="TLS private key PEM file (required with --certfile)")
    parser.add_argument("--secure-cookies", action="store_true",
                        help="mark the session cookie Secure (use when HTTPS is terminated by a reverse proxy; "
                             "implied by --certfile)")
    parser.add_argument("--integrity-root", action="append", default=[], metavar="DIR",
                        help="directory the dashboard may hash for file-integrity checks (repeatable; "
                             "also read from NETAUDIT_INTEGRITY_ROOTS). Without it, integrity paths are disabled.")
    args = parser.parse_args()
    if args.set_password:
        set_web_password()
        return
    if bool(args.certfile) != bool(args.keyfile):
        raise SystemExit("--certfile and --keyfile must be supplied together")
    SECURE_COOKIES = bool(args.certfile) or args.secure_cookies
    env_roots = [item for item in os.environ.get("NETAUDIT_INTEGRITY_ROOTS", "").split(os.pathsep) if item]
    INTEGRITY_ROOTS = [str(Path(item).resolve()) for item in list(args.integrity_root) + env_roots]
    ensure_state_dir()
    _load_traffic_hourly()
    # Wire the IDS agent to the shared engine + SQLite store so capture -> engine ->
    # storage is connected (it was previously constructed nowhere). Capture itself is
    # opt-in via POST /api/ids/start; saved rules are loaded now.
    IDS_AGENT = ids_agent.IDSAgent(IDS_DB, mode="detect", engine=IDS_ENGINE)
    ids_apply_saved_rules()
    bootstrapped_password = ensure_default_web_password()
    if bootstrapped_password:
        print("=" * 60)
        print("First run: a temporary web password has been generated.")
        print(f"  Temporary password: {bootstrapped_password}")
        print("You will be required to change it on first login. It is shown")
        print("only this once - if lost, re-run with --set-password instead.")
        print("=" * 60)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: dashboard is bound beyond localhost; use HTTPS/reverse proxy on untrusted networks.")
    threading.Thread(target=job_worker, daemon=True).start()
    context = None
    if args.certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.certfile, args.keyfile)
    try:
        server = DashboardServer((args.host, args.port), MonitorHandler, ssl_context=context)
    except OSError as error:
        # A raw traceback here (e.g. WinError 10049 / EADDRNOTAVAIL) is confusing for a
        # beginner. The usual cause is --host pointing at an IP this machine does not own.
        detected = netaudit.detect_local_ip()
        print(f"[!] cannot bind dashboard to {args.host}:{args.port}: {error}")
        print("    --host must be a local address or 0.0.0.0 (all interfaces).")
        if detected:
            print(f"    This machine's detected address is {detected}; to share on the LAN run:")
            print(f"      python web_monitor.py --host 0.0.0.0 --port {args.port}")
            print(f"    then open  http://{detected}:{args.port}  from other devices.")
        raise SystemExit(2)
    scheme = "https" if context else "http"
    shown_host = _dashboard_display_host(args.host, netaudit.detect_local_ip())
    print(f"NetAudit dashboard: {scheme}://{shown_host}:{args.port}")
    print(f"State directory: {STATE_DIR}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        with IDS_LOCK:
            if IDS_AGENT is not None:
                IDS_AGENT.stop()
                IDS_AGENT.close()


if __name__ == "__main__":
    load_web_history()
    main()
