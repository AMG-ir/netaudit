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
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time

# Every firewall command runs with a hard timeout. A hung `nft`/`netsh` (kernel
# lock, unresponsive firewall backend) must not block the IDS engine's worker,
# which would stall detection for every other event.
COMMAND_TIMEOUT = 15

# nftables hook location. These are the defaults for a standard `inet filter input`
# chain; an operator whose host uses a different table/chain overrides them (or edits
# only these three constants) instead of touching the command-building logic. The
# defaults are intentionally identical to the previous hardcoded values.
NFT_HOOK_FAMILY = "inet"
NFT_HOOK_TABLE = "filter"
NFT_HOOK_CHAIN = "input"

# Tag written into every NetAudit rule so unblock()/find_rule_handle() only ever
# match a rule we created, never an administrator's hand-added rule on the same IP.
DEFAULT_RULE_NAME = "NetAudit-IDS-Temporary"
# If a block's expiry removal fails, retry after this interval rather than forgetting it
# (a forgotten failed removal = an orphaned drop rule with no tracker to clean it up).
EXPIRE_RETRY_SECONDS = 60


def _nft_hook():
    return [NFT_HOOK_FAMILY, NFT_HOOK_TABLE, NFT_HOOK_CHAIN]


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
_GATEWAYS_AT = 0.0
# A long-running agent's network can change (roaming, VPN, DHCP renew); a gateway cached
# forever would keep protecting a router that is no longer ours (and miss the new one).
# Expire the cache so it is refreshed periodically.
GATEWAY_TTL_SECONDS = 300


def _default_gateways():
    """Best-effort set of default-gateway IPs (v4 and v6) so we never block the router.
    A port-sweep rule firing against the gateway would cut the host off from its own
    network, so treat it like loopback/own-IP. Cached for GATEWAY_TTL_SECONDS; empty on
    any failure."""
    global _GATEWAYS, _GATEWAYS_AT
    now = time.time()
    if _GATEWAYS is not None and (now - _GATEWAYS_AT) < GATEWAY_TTL_SECONDS:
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
                                         encoding="utf-8", errors="replace",
                                         timeout=COMMAND_TIMEOUT).stdout
                    _collect(out, windows=True)
                except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
                    pass
        else:
            # `ip route` is IPv4; the IPv6 default route needs a separate `ip -6 route`.
            for args in (["ip", "route", "show", "default"],
                         ["ip", "-6", "route", "show", "default"]):
                try:
                    out = subprocess.run(args, capture_output=True, text=True,
                                         encoding="utf-8", errors="replace",
                                         timeout=COMMAND_TIMEOUT).stdout
                    _collect(out, windows=False)
                except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
                    pass
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        gateways = set()
    _GATEWAYS = gateways
    _GATEWAYS_AT = time.time()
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


def block_command(address, rule_name=DEFAULT_RULE_NAME):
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
    # Tag our own rule with a comment so find_rule_handle() can tell a NetAudit block
    # apart from an administrator's hand-added rule that happens to use the same
    # address - without this, unblock() could delete a rule it never created.
    return ["nft", "insert", "rule", *_nft_hook(), family, "saddr", address,
            "drop", "comment", rule_name]


def unblock_command(address, rule_name=DEFAULT_RULE_NAME, handle=None):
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
    return ["nft", "delete", "rule", *_nft_hook(), "handle", str(handle)]


def find_rule_handle(address, rule_name=DEFAULT_RULE_NAME, runner=subprocess.run):
    """
    Look up the nftables handle of the block rule NetAudit created for `address`.

    Two safety properties, both from real review findings:
      1. Only our OWN rule is matched - it is tagged with `comment "<rule_name>"`.
         Without this, a hand-added admin rule using the same address would be
         found and deleted.
      2. The address must be an EXACT host, never a network: a naive substring or
         even a digit/dot-bounded match lets `10.0.0.128` match the CIDR rule
         `ip saddr 10.0.0.128/25`, which is a different rule. We extract the saddr
         token and compare it as an ipaddress, rejecting anything with a `/`.

    Returns None if no matching rule is found. Windows has no equivalent (netsh
    deletes by name/remoteip directly).
    """
    address = validate_address(address)
    try:
        result = runner(["nft", "-a", "list", "chain", *_nft_hook()],
                        capture_output=True, text=True, encoding="utf-8", errors="replace",
                        check=False, timeout=COMMAND_TIMEOUT)
    except (OSError, FileNotFoundError, subprocess.TimeoutExpired):
        return None
    try:
        target = ipaddress.ip_address(address)
    except ValueError:
        return None
    marker = f'comment "{rule_name}"'
    for line in result.stdout.splitlines():
        if "drop" not in line or marker not in line:
            continue
        addr = re.search(r"\bsaddr\s+(\S+)", line)
        if not addr:
            continue
        token = addr.group(1)
        if "/" in token:  # network/CIDR, never the exact host rule we created
            continue
        try:
            if ipaddress.ip_address(token) != target:
                continue
        except ValueError:
            continue
        handle = re.search(r"handle (\d+)", line)
        if handle:
            return handle.group(1)
    return None


def _platform_supported():
    return platform.system().lower() in ("windows", "linux")


def apply_block(address, enforce=False, runner=subprocess.run):
    address = validate_address(address)
    if not _platform_supported():
        # No verified backend for this OS (e.g. macOS uses pf/ipfw, which NetAudit does
        # not implement). Refuse cleanly rather than issuing a bogus nft command.
        return {"enforced": False, "command": None, "reason": "unsupported-platform",
                "detail": f"no firewall backend for {platform.system()}"}
    if is_protected_address(address):
        return {"enforced": False, "command": None, "reason": "protected-address",
                "detail": f"{address} is this host or loopback - refusing to block it"}
    command = block_command(address)
    if not enforce:
        return {"enforced": False, "command": command, "reason": "dry-run"}
    try:
        result = runner(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                        check=False, shell=False, timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"enforced": False, "command": command, "reason": "command-timeout",
                "detail": f"firewall command exceeded {COMMAND_TIMEOUT}s"}
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        # Missing firewall binary (FileNotFoundError), spawn failure, or an undecodable
        # stream must degrade to a structured result, never crash the caller.
        return {"enforced": False, "command": command, "reason": "command-error",
                "detail": f"{type(error).__name__}: {error}"}
    enforced = {"enforced": result.returncode == 0, "command": command,
                "returncode": result.returncode, "stderr": result.stderr[-500:]}
    if enforced["enforced"] and platform.system().lower() != "windows":
        # nftables gives nothing back on add; look the rule up separately so
        # unblock() later has something concrete to delete.
        enforced["handle"] = find_rule_handle(address, runner=runner)
    return enforced


def apply_unblock(address, rule_name="NetAudit-IDS-Temporary", handle=None, runner=subprocess.run):
    address = validate_address(address)
    if not _platform_supported():
        return {"enforced": False, "command": None, "reason": "unsupported-platform"}
    is_windows = platform.system().lower() == "windows"
    if not is_windows and handle is None:
        handle = find_rule_handle(address, runner=runner)
        if handle is None:
            # Nothing found to remove - treat as already-unblocked rather than
            # an error, since the end state (no block in place) is correct.
            return {"enforced": True, "command": None, "reason": "no-matching-rule"}
    command = unblock_command(address, rule_name=rule_name, handle=handle)
    try:
        result = runner(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                        check=False, shell=False, timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"enforced": False, "command": command, "reason": "command-timeout"}
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        return {"enforced": False, "command": command, "reason": "command-error",
                "detail": f"{type(error).__name__}: {error}"}
    return {"enforced": result.returncode == 0, "command": command,
            "returncode": result.returncode, "stderr": result.stderr[-500:]}


class FirewallEnforcer:
    """
    Blocks are self-expiring: block(address, ttl) schedules its own removal
    after `ttl` seconds via a background timer, so "temporary" is no longer
    just a label - nothing else needs to remember to call unblock() later.

    Two additional safety nets for the most failure-prone part of enforcement:
      * release_all() removes every block this process still tracks - call it on
        controlled shutdown so stopping the IDS does not leave drops behind.
      * If a `ledger_path` is given, the set of blocked addresses is persisted to
        disk. The expiry timers are in-memory daemon threads, so a crash/restart
        would otherwise leave rules in place forever; release_stale_blocks() reads
        the ledger and removes those rules on the next start. Only ADDRESSES are
        persisted (never nft handles, which are not stable across a firewall
        reload) - each is re-resolved by comment+exact-host at cleanup time, so a
        stale entry can only ever remove a NetAudit-tagged rule, not an admin's.
    """
    def __init__(self, enforce=False, runner=subprocess.run, ledger_path=None):
        self.enforce = enforce
        self.runner = runner
        self.ledger_path = ledger_path
        self._lock = threading.Lock()
        self._active = {}   # address -> {"handle": ..., "timer": Timer}
        if ledger_path:
            self._write_ledger()

    def _write_ledger(self):
        # Best-effort; a ledger write failure must never break blocking. No-op when
        # no ledger path is configured (the common in-memory / test case).
        if not self.ledger_path:
            return
        try:
            tmp = self.ledger_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"blocked": sorted(self._active)}, fh)
            os.replace(tmp, self.ledger_path)
        except OSError:
            pass

    def active_blocks(self):
        """Read-only snapshot of addresses this process currently blocks (for audit)."""
        with self._lock:
            return sorted(self._active)

    def block(self, address, ttl=300):
        address = validate_address(address)
        with self._lock:
            existing = self._active.get(address)
            if existing is not None:
                # Already blocked: issuing a second block would create a second nft rule
                # that unblock() (which deletes one handle) would leave orphaned. Extend
                # the TTL of the rule we already track instead of stacking another.
                existing["timer"].cancel()
                existing["timer"] = self._arm(address, ttl)
                return True
            result = apply_block(address, enforce=self.enforce, runner=self.runner)
            if not result["enforced"]:
                return False
            self._active[address] = {"handle": result.get("handle"),
                                     "timer": self._arm(address, ttl)}
            self._write_ledger()
            return True

    def _arm(self, address, ttl):
        timer = threading.Timer(max(1, int(ttl)), self._expire, args=(address,))
        timer.daemon = True
        timer.start()
        return timer

    def _expire(self, address):
        # Only forget the block once the firewall confirms removal; if the delete fails
        # (transient nft error) keep tracking + retry, otherwise the drop rule would be
        # orphaned with no record left to clean it up.
        with self._lock:
            entry = self._active.get(address)
            if entry is None:
                return
            result = apply_unblock(address, handle=entry.get("handle"), runner=self.runner)
            if result["enforced"]:
                self._active.pop(address, None)
                self._write_ledger()
            else:
                entry["timer"] = self._arm(address, EXPIRE_RETRY_SECONDS)

    def unblock(self, address):
        address = validate_address(address)
        with self._lock:
            entry = self._active.get(address)
            if entry is not None:
                entry["timer"].cancel()
            handle = entry.get("handle") if entry else None
            result = apply_unblock(address, handle=handle, runner=self.runner)
            if entry is not None:
                if result["enforced"]:
                    self._active.pop(address, None)
                    self._write_ledger()
                else:
                    # Removal failed: keep tracking so release_all/next start can retry.
                    entry["timer"] = self._arm(address, EXPIRE_RETRY_SECONDS)
            return result["enforced"]

    def release_all(self):
        """Unblock every address this process still tracks (controlled shutdown).

        Removal is attempted first and an address is only dropped from tracking/ledger
        once confirmed; anything that failed to be removed stays in the ledger so the
        crash-recovery path (release_stale_blocks on next start) cleans it up later."""
        with self._lock:
            entries = list(self._active.items())
            for entry in entries:
                entry[1]["timer"].cancel()
        released = []
        for address, entry in entries:
            result = apply_unblock(address, handle=entry.get("handle"), runner=self.runner)
            if result["enforced"]:
                released.append(address)
        with self._lock:
            for address in released:
                self._active.pop(address, None)
            self._write_ledger()
        return released

    @staticmethod
    def release_stale_blocks(ledger_path, runner=subprocess.run, rule_name=DEFAULT_RULE_NAME):
        """Clean up blocks left by a previous (crashed) run, from its ledger.

        Re-resolves each address's handle NOW via find_rule_handle (comment + exact
        host), so a stale/changed handle can never delete an unrelated rule. Safe to
        call on start; clears the ledger afterwards.
        """
        try:
            with open(ledger_path, "r", encoding="utf-8") as fh:
                addresses = list(json.load(fh).get("blocked", []))
        except (OSError, ValueError):
            return []
        released = []
        for address in addresses:
            try:
                res = apply_unblock(address, rule_name=rule_name, handle=None, runner=runner)
            except ValueError:
                continue  # address no longer valid; skip
            if res.get("enforced"):
                released.append(address)
        # Rewrite the ledger empty (or leave nothing) so we don't retry forever.
        try:
            with open(ledger_path, "w", encoding="utf-8") as fh:
                json.dump({"blocked": []}, fh)
        except OSError:
            pass
        return released
