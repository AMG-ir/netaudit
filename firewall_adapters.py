"""Explicit, auditable firewall adapters. Dry-run is the default.

Fixes applied after review:
  - unblock() is now actually implemented for both platforms (it used to be
    hardcoded to return False, meaning a block could never be programmatically
    rolled back).
  - FirewallEnforcer.block() now schedules its own expiry via a timer, so a
    "temporary" block actually becomes un-blocked after `ttl` seconds instead
    of silently staying in place forever (nothing previously called unblock()
    automatically).
  - A built-in safety guard refuses to block loopback or this machine's own
    detected IP, so a noisy/self-triggered rule can't accidentally cut the
    host off from its own network. This is a minimal guard, not a full
    allowlist - callers should still pass their gateway/management IPs to the
    IDS engine's own allowlist for anything beyond self-protection.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading

# Every firewall command runs with a hard timeout. A hung `nft`/`netsh` (kernel
# lock, unresponsive firewall backend) must not block the IDS engine's worker,
# which would stall detection for every other event.
COMMAND_TIMEOUT = 15


def validate_address(address):
    ipaddress.ip_address(str(address))
    return str(address)


def _local_ip():
    """Best-effort detection of this host's own LAN IPv4, so we can refuse to
    block it. Failure here just means the self-protection check is skipped
    for that one address - it never blocks the whole function."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet actually sent for UDP
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _local_addresses():
    """Set of this host's own routable addresses across BOTH families. The IPv4-only
    _local_ip() left an IPv6 host able to block its own address (and gateway) when
    enforcement is on, so self-protection must consider IPv6 too. Each family uses a
    UDP 'connect' that selects the source address without sending a packet; a family
    with no route simply contributes nothing."""
    addrs = set()
    for fam, probe in ((socket.AF_INET, ("10.255.255.255", 1)),
                       (socket.AF_INET6, ("2001:4860:4860::8888", 1))):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
        except OSError:  # family unavailable on this host
            continue
        try:
            s.connect(probe)
            addrs.add(s.getsockname()[0])
        except OSError:
            pass
        finally:
            s.close()
    return addrs


_GATEWAYS = None


def _default_gateways():
    """Best-effort set of default-gateway IPs (v4 and v6) so we never block the router.
    A port-sweep rule firing against the gateway would cut the host off from its own
    network, so treat it like loopback/own-IP. Cached; empty on any failure."""
    global _GATEWAYS
    if _GATEWAYS is not None:
        return _GATEWAYS
    gateways = set()

    def _collect(out, windows):
        if windows:
            for line in out.splitlines():
                if "0.0.0.0" in line or "::" in line:
                    for token in line.split():
                        try:
                            addr = ipaddress.ip_address(token)
                            if not addr.is_loopback:
                                gateways.add(str(addr))
                        except ValueError:
                            pass
        else:
            tokens = out.split()
            for i, token in enumerate(tokens):
                if token == "via" and i + 1 < len(tokens):
                    try:
                        gateways.add(str(ipaddress.ip_address(tokens[i + 1])))
                    except ValueError:
                        pass

    try:
        if platform.system().lower() == "windows":
            for args in (["route", "print", "0.0.0.0"], ["route", "print", "-6"]):
                try:
                    out = subprocess.run(args, capture_output=True, text=True,
                                         timeout=COMMAND_TIMEOUT).stdout
                    _collect(out, windows=True)
                except (OSError, subprocess.SubprocessError):
                    pass
        else:
            # `ip route` is IPv4; the IPv6 default route needs a separate `ip -6 route`.
            for args in (["ip", "route", "show", "default"],
                         ["ip", "-6", "route", "show", "default"]):
                try:
                    out = subprocess.run(args, capture_output=True, text=True,
                                         timeout=COMMAND_TIMEOUT).stdout
                    _collect(out, windows=False)
                except (OSError, subprocess.SubprocessError):
                    pass
    except (OSError, subprocess.SubprocessError):
        gateways = set()
    _GATEWAYS = gateways
    return _GATEWAYS


def is_protected_address(address):
    """Addresses this module will never block, regardless of enforce=True."""
    try:
        ip = ipaddress.ip_address(str(address))
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    text = str(ip)
    if text in _default_gateways():
        return True
    return text in _local_addresses()


def block_command(address, rule_name="NetAudit-IDS-Temporary"):
    address = validate_address(address)
    if platform.system().lower() == "windows":
        return ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}",
                "dir=in", "action=block", f"remoteip={address}"]
    # Two correctness points for the nftables path:
    #   1. `insert` (not `add`) puts the drop at the TOP of the chain. A typical
    #      input chain starts with `ct state established accept`, so an appended
    #      rule would never fire for an already-established connection - the block
    #      would silently do nothing.
    #   2. Match the right address family: `ip saddr` is IPv4-only; IPv6 needs
    #      `ip6 saddr`, otherwise an IPv6 block is accepted by nft but matches nothing.
    version = ipaddress.ip_address(address).version
    family = "ip" if version == 4 else "ip6"
    return ["nft", "insert", "rule", "inet", "filter", "input", family, "saddr", address, "drop"]


def unblock_command(address, rule_name="NetAudit-IDS-Temporary", handle=None):
    """
    The command to remove a previously-added block.
    On Windows, netsh identifies rules by name (+ remoteip to be precise, in
    case the same rule name is reused for multiple addresses).
    On Linux, nftables has no stable name-based handle for a plain rule, so
    the caller must supply the numeric `handle` nft reported when the rule
    was added (see find_rule_handle()) - without it there is nothing safe to
    delete, since guessing a rule by content alone risks matching (and
    removing) an unrelated rule an administrator added by hand.
    """
    address = validate_address(address)
    if platform.system().lower() == "windows":
        return ["netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name}", f"remoteip={address}"]
    if handle is None:
        raise ValueError("Removing an nftables rule requires its handle - "
                          "call find_rule_handle() after adding it.")
    return ["nft", "delete", "rule", "inet", "filter", "input", "handle", str(handle)]


def find_rule_handle(address, runner=subprocess.run):
    """
    Look up the nftables handle of the block rule for `address`, by listing
    the chain with handles shown (`-a`) and matching the address + action.
    Returns None if no matching rule is found (e.g. it was already removed,
    or never got created). Windows has no equivalent - it isn't needed there,
    since netsh deletes by name/remoteip directly.
    """
    address = validate_address(address)
    try:
        result = runner(["nft", "-a", "list", "chain", "inet", "filter", "input"],
                         capture_output=True, text=True, check=False, timeout=COMMAND_TIMEOUT)
    except (OSError, FileNotFoundError, subprocess.TimeoutExpired):
        return None
    # Match the address only as a whole token, never as a substring: a naive
    # `address in line` would let "10.0.0.1" match the rule for "10.0.0.10" (or
    # "10.0.0.1" inside a CIDR like "10.0.0.128/25"), so unblock() would delete
    # an unrelated rule. The lookarounds forbid a digit or dot on either side,
    # which is exactly what separates one address token from another in nft's
    # `ip saddr <addr>` output while still allowing the trailing space/newline.
    token = re.compile(rf"(?<![\d.]){re.escape(address)}(?![\d.])")
    for line in result.stdout.splitlines():
        if "drop" in line and token.search(line):
            match = re.search(r"handle (\d+)", line)
            if match:
                return match.group(1)
    return None


def apply_block(address, enforce=False, runner=subprocess.run):
    address = validate_address(address)
    if is_protected_address(address):
        return {"enforced": False, "command": None, "reason": "protected-address",
                "detail": f"{address} is this host or loopback - refusing to block it"}
    command = block_command(address)
    if not enforce:
        return {"enforced": False, "command": command, "reason": "dry-run"}
    try:
        result = runner(command, capture_output=True, text=True, check=False,
                        shell=False, timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"enforced": False, "command": command, "reason": "command-timeout",
                "detail": f"firewall command exceeded {COMMAND_TIMEOUT}s"}
    enforced = {"enforced": result.returncode == 0, "command": command,
                "returncode": result.returncode, "stderr": result.stderr[-500:]}
    if enforced["enforced"] and platform.system().lower() != "windows":
        # nftables gives nothing back on add; look the rule up separately so
        # unblock() later has something concrete to delete.
        enforced["handle"] = find_rule_handle(address, runner=runner)
    return enforced


def apply_unblock(address, rule_name="NetAudit-IDS-Temporary", handle=None, runner=subprocess.run):
    address = validate_address(address)
    is_windows = platform.system().lower() == "windows"
    if not is_windows and handle is None:
        handle = find_rule_handle(address, runner=runner)
        if handle is None:
            # Nothing found to remove - treat as already-unblocked rather than
            # an error, since the end state (no block in place) is correct.
            return {"enforced": True, "command": None, "reason": "no-matching-rule"}
    command = unblock_command(address, rule_name=rule_name, handle=handle)
    try:
        result = runner(command, capture_output=True, text=True, check=False,
                        shell=False, timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"enforced": False, "command": command, "reason": "command-timeout"}
    return {"enforced": result.returncode == 0, "command": command,
            "returncode": result.returncode, "stderr": result.stderr[-500:]}


class FirewallEnforcer:
    """
    Blocks are self-expiring: block(address, ttl) schedules its own removal
    after `ttl` seconds via a background timer, so "temporary" is no longer
    just a label - nothing else needs to remember to call unblock() later.
    """
    def __init__(self, enforce=False, runner=subprocess.run):
        self.enforce = enforce
        self.runner = runner
        self._lock = threading.Lock()
        self._active = {}   # address -> {"handle": ..., "timer": Timer}

    def block(self, address, ttl=300):
        address = validate_address(address)
        result = apply_block(address, enforce=self.enforce, runner=self.runner)
        if not result["enforced"]:
            return False
        with self._lock:
            existing = self._active.pop(address, None)
            if existing is not None:
                existing["timer"].cancel()  # extend/replace, don't stack timers
            timer = threading.Timer(max(1, int(ttl)), self._expire, args=(address,))
            timer.daemon = True
            self._active[address] = {"handle": result.get("handle"), "timer": timer}
            timer.start()
        return True

    def _expire(self, address):
        with self._lock:
            entry = self._active.pop(address, None)
        if entry is not None:
            apply_unblock(address, handle=entry.get("handle"), runner=self.runner)

    def unblock(self, address):
        address = validate_address(address)
        with self._lock:
            entry = self._active.pop(address, None)
            if entry is not None:
                entry["timer"].cancel()
        handle = entry.get("handle") if entry else None
        result = apply_unblock(address, handle=handle, runner=self.runner)
        return result["enforced"]
