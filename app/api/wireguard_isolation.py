#!/usr/bin/env python3
#
# app/api/wireguard_isolation.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WireGuard client isolation firewall rules.

SECURITY NOTE: Client isolation only blocks peer-to-peer traffic through the
FORWARD chain. Isolated peers can still reach the WireGuard host itself
(INPUT chain) and any services bound to the tunnel interface. To fully
isolate peers from the host, additional INPUT rules would be required.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import sqlite3
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_interface

from starlette.concurrency import run_in_threadpool

from ..db.sqlite_interfaces import (
	get_interface,
)
from ..db.sqlite_peers import iter_peer_address_ips

_log = logging.getLogger(__name__)
MAX_CHAIN = 28

__all__ = [
	"IsolationResult",
	"apply_client_isolation_runtime",
	"build_client_isolation_post_rules",
	"cleanup_client_isolation",
	"client_iso_chain_name",
	"extract_peer_ips",
	"shutdown_interface_fail_closed",
]

# Linux interface name validation (IFNAMSIZ=16, but 15 chars max)
_IFACE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,15}$")

# IP/subnet validation regex (IPv4 and IPv6 with optional CIDR)
_IP_SUBNET_RE = re.compile(r"^[0-9a-fA-F.:]+(/\d{1,3})?$")

# Firewall configuration per IP version
_FW_CONFIG = {
	"v4": {"cmd": "iptables", "host_mask": "/32", "ipv6": False},
	"v6": {"cmd": "ip6tables", "host_mask": "/128", "ipv6": True},
}

# Maximum stale rules to remove in one pass (prevents infinite loops)
MAX_STALE_RULES = 50
_SHUTDOWN_TIMEOUT_SECONDS = 30.0

# iptables stderr phrases that are benign for a given operation. A rule-install
# operation (-I/-A) has no benign failure: a missing DROP rule is a policy bypass.
_CHAIN_GONE = ("No chain/target/match", "No such file or directory")
_BENIGN_BY_OP: dict[str, tuple[str, ...]] = {
	"-N": ("Chain already exists",),
	"-F": _CHAIN_GONE,
	"-X": _CHAIN_GONE,
	"-D": (*_CHAIN_GONE, "does a matching rule exist"),
}


def _benign_phrases_for_op(op: str) -> tuple[str, ...]:
	"""Return the iptables stderr phrases tolerated for one operation flag."""
	return _BENIGN_BY_OP.get(op, ())


@dataclass
class IsolationResult:
	"""Result of applying client isolation rules."""

	applied: bool = False
	rules_ok: int = 0
	rules_failed: int = 0
	errors: list[str] = field(default_factory=list)
	# The interface is provably not running, so there is nothing to enforce.
	interface_down: bool = False

	@property
	def failed(self) -> bool:
		"""True when the isolation policy may not be in force."""
		return bool(self.rules_failed or self.errors) or not (self.applied or self.interface_down)


def _validate_ip_or_subnet(value: str, label: str) -> str:
	"""Validate IP or subnet string before embedding in iptables rules.

	Raises:
	    ValueError: If value contains unsafe characters.
	"""
	if not _IP_SUBNET_RE.fullmatch(value):
		raise ValueError(f"Refusing to embed unsafe {label} in iptables rule: {value!r}")
	return value


def _parse_subnet(addr: str | None) -> str | None:
	"""Parse an interface address and return the network in CIDR notation."""
	if not addr:
		return None
	try:
		return str(ip_interface(addr).network)
	except ValueError:
		return None


def _sorted_ips(ip_list: set[str]) -> list[str]:
	"""Sort IP addresses in natural numeric order."""

	def _sort_key(ip_str: str) -> tuple[int, IPv4Address | IPv6Address]:
		try:
			addr = ip_address(ip_str)
			return (0 if isinstance(addr, IPv4Address) else 1, addr)
		except ValueError:
			# Fallback for invalid IPs - shouldn't happen but be safe
			return (2, IPv4Address("0.0.0.0"))  # noqa: S104  (a sort key, not a bind address)

	return sorted(ip_list, key=_sort_key)


def client_iso_chain_name(interface_name: str, *, ipv6: bool = False, staging: bool = False) -> str:
	"""Return deterministic firewall chain name for client-isolation rules.

	``staging=True`` names the scratch chain a new rule set is built in before
	it replaces the live chain (same length, different prefix).

	SECURITY: Truncates the base name BEFORE appending the hash suffix to
	ensure the hash is never clipped. This prevents collisions when different
	interface names normalize to the same truncated base.
	"""
	prefix = ("WBIST" if staging else "WBISO") + ("6_" if ipv6 else "4_")

	# Hash suffix for collision prevention (6 hex chars = 24 bits)
	hash_suffix = hashlib.sha256(interface_name.encode()).hexdigest()[:6]

	# iptables chain names limited to 28 chars
	# Structure: prefix (7) + base (variable) + "_" (1) + hash (6) = 14 + base
	# max_base = 28 - 7 - 1 - 6 = 14
	max_base = MAX_CHAIN - len(prefix) - 1 - len(hash_suffix)

	# Normalize and truncate base FIRST
	base = re.sub(r"[^A-Za-z0-9_]", "_", interface_name)[:max_base]

	return f"{prefix}{base}_{hash_suffix}"


def extract_peer_ips(peer_address: str | None) -> tuple[str | None, str | None]:
	"""Extract IPv4/IPv6 host addresses from a stored peer_address string."""
	if not peer_address:
		return None, None
	v4: str | None = None
	v6: str | None = None
	for ip in iter_peer_address_ips(peer_address):
		if isinstance(ip, IPv4Address):
			v4 = str(ip)
		else:
			v6 = str(ip)
	return v4, v6


def _build_rules_for_version(
	interface_name: str,
	*,
	subnet: str | None,
	isolated_ips: list[str],
	ipv6: bool,
) -> tuple[list[str], list[str]]:
	"""Build PostUp/PostDown rules for a single IP version."""
	up_rules: list[str] = []
	down_rules: list[str] = []

	if not subnet:
		return up_rules, down_rules

	config = _FW_CONFIG["v6" if ipv6 else "v4"]
	cmd = config["cmd"]
	host_mask = config["host_mask"]
	chain = client_iso_chain_name(interface_name, ipv6=ipv6)

	# Validate subnet before embedding
	try:
		safe_subnet = _validate_ip_or_subnet(subnet, "subnet")
	except ValueError as e:
		_log.error("CLIENT_ISO: %s", e)
		return up_rules, down_rules

	# Create/flush chain (2>/dev/null masks "chain exists" errors which are expected)
	up_rules.extend(
		[
			f"{cmd} -N {chain} 2>/dev/null || true",
			f"{cmd} -F {chain}",
			f"{cmd} -D FORWARD -i %i -o %i -j {chain} 2>/dev/null || true",
		]
	)

	if isolated_ips:
		up_rules.append(f"{cmd} -I FORWARD 1 -i %i -o %i -j {chain}")
		for ip in _sorted_ips(set(isolated_ips)):
			try:
				safe_ip = _validate_ip_or_subnet(ip, "peer IP")
			except ValueError as e:
				_log.error("CLIENT_ISO: %s", e)
				continue
			up_rules.append(f"{cmd} -A {chain} -s {safe_ip}{host_mask} -d {safe_subnet} -j DROP")
			up_rules.append(f"{cmd} -A {chain} -s {safe_subnet} -d {safe_ip}{host_mask} -j DROP")
	else:
		up_rules.append(f"{cmd} -X {chain} 2>/dev/null || true")

	down_rules.extend(
		[
			f"{cmd} -D FORWARD -i %i -o %i -j {chain} 2>/dev/null || true",
			f"{cmd} -F {chain} 2>/dev/null || true",
			f"{cmd} -X {chain} 2>/dev/null || true",
		]
	)

	return up_rules, down_rules


def build_client_isolation_post_rules(
	interface_name: str,
	*,
	v4_subnet: str | None,
	v6_subnet: str | None,
	isolated_v4_ips: list[str],
	isolated_v6_ips: list[str],
) -> tuple[list[str], list[str]]:
	"""Build PostUp/PostDown shell commands for peer-to-peer isolation.

	NOTE: Error output is silenced for chain-exists/chain-not-found cases
	which are expected during normal operation. Check logs for other failures.
	"""
	all_up: list[str] = []
	all_down: list[str] = []

	# IPv4 rules
	up4, down4 = _build_rules_for_version(
		interface_name,
		subnet=v4_subnet,
		isolated_ips=isolated_v4_ips,
		ipv6=False,
	)
	all_up.extend(up4)
	all_down.extend(down4)

	# IPv6 rules
	up6, down6 = _build_rules_for_version(
		interface_name,
		subnet=v6_subnet,
		isolated_ips=isolated_v6_ips,
		ipv6=True,
	)
	all_up.extend(up6)
	all_down.extend(down6)

	return all_up, all_down


def _load_isolation_inputs(
	conn: sqlite3.Connection,
	interface_name: str,
) -> tuple[str | None, str | None, list[str], list[str]] | None:
	"""Load interface subnets and isolated-peer IPs (synchronous SQLite I/O).

	Returns ``None`` when the interface does not exist. Run via
	``run_in_threadpool`` so the blocking SQLite access stays off the event loop.
	"""
	iface = get_interface(conn, interface_name)
	if not iface:
		return None

	v4_subnet = _parse_subnet(iface["address"])
	v6_subnet = _parse_subnet(iface["address6"])

	cur = conn.execute(
		"""
        SELECT peer_address
        FROM peers
        WHERE interface = ? AND is_enabled = 1 AND client_isolation = 1
        """,
		(interface_name,),
	)
	isolated_v4: list[str] = []
	isolated_v6: list[str] = []
	for row in cur.fetchall():
		ipv4, ipv6 = extract_peer_ips(row["peer_address"])
		if ipv4:
			isolated_v4.append(ipv4)
		if ipv6:
			isolated_v6.append(ipv6)

	return v4_subnet, v6_subnet, isolated_v4, isolated_v6


_APPLY_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = weakref.WeakKeyDictionary()


async def apply_client_isolation_runtime(
	interface_name: str,
	conn: sqlite3.Connection,
	run_wg_command: Callable[..., Awaitable[tuple[int, str, str]]] | None = None,
) -> IsolationResult:
	"""Apply per-peer client-isolation rules to a running interface.

	Applies for one interface run one at a time: they share one staging chain,
	and the inputs are read inside the lock so the last apply sees the newest
	state. Process-local, like the rest of the control plane (single worker).
	"""
	locks = _APPLY_LOCKS.setdefault(asyncio.get_running_loop(), {})
	async with locks.setdefault(interface_name, asyncio.Lock()):
		return await _apply_client_isolation_unlocked(interface_name, conn, run_wg_command)


async def _apply_client_isolation_unlocked(
	interface_name: str,
	conn: sqlite3.Connection,
	run_wg_command: Callable[..., Awaitable[tuple[int, str, str]]] | None = None,
) -> IsolationResult:
	"""Apply per-peer client-isolation rules (caller holds the interface lock).

	Returns:
	    IsolationResult with counts of successful/failed rule applications.
	"""
	result = IsolationResult()

	# Validate interface name to prevent iptables argument injection
	if not _IFACE_RE.fullmatch(interface_name):
		_log.error("CLIENT_ISO: refusing invalid interface name: %r", interface_name)
		result.errors.append(f"Invalid interface name: {interface_name}")
		return result

	# Import default run_wg_command if not provided
	if run_wg_command is None:
		from .wireguard_utils import run_wg_command as _run_wg_command

		run_wg_command = _run_wg_command

	# SQLite I/O is synchronous; offload it so the event loop is not blocked.
	# The connection is check_same_thread=False and has a single logical owner
	# here, so a threadpool hop is safe (see sqlite_runtime connection contract).
	loaded = await run_in_threadpool(_load_isolation_inputs, conn, interface_name)
	if loaded is None:
		return result
	v4_subnet, v6_subnet, isolated_v4, isolated_v6 = loaded

	code, _, _ = await run_wg_command("wg", "show", interface_name)
	if code != 0:
		code, stdout, stderr = await run_wg_command("wg", "show", "interfaces")
		if code == 0 and interface_name not in stdout.split():
			result.interface_down = True
		else:
			result.errors.append(f"State of {interface_name} could not be determined: {stderr.strip() or 'wg show failed'}")
		return result

	async def _run_ignore(*args: str) -> int:
		"""Execute an iptables command, classifying failures per operation.

		Benign (tolerated) stderr depends on the iptables operation: a missing
		chain/rule is expected for cleanup (``-F``/``-X``/``-D``) and a
		pre-existing chain for creation (``-N``). A failed ``-I``/``-A`` that
		installs a DROP or FORWARD-jump rule is never benign — treating it so
		would let client isolation fail open.
		"""
		cmd_name = args[0] if args else ""
		op = args[1] if len(args) > 1 else ""
		code_inner, _, stderr_inner = await run_wg_command(*args)
		if code_inner == 0:
			result.rules_ok += 1
			return code_inner

		benign = _benign_phrases_for_op(op)
		if stderr_inner and benign and any(msg in stderr_inner for msg in benign):
			return code_inner

		_log.debug("CLIENT_ISO runtime cmd failed (%s %s): %s", cmd_name, op, stderr_inner.strip() if stderr_inner else "")
		result.rules_failed += 1
		result.errors.append(f"{cmd_name} {op} failed: {stderr_inner.strip() if stderr_inner else 'non-zero exit'}")
		return code_inner

	async def _apply_for_version(
		subnet: str | None,
		isolated_ips: list[str],
		ipv6: bool,
	) -> None:
		"""Apply isolation rules for one IP version."""
		if not subnet:
			return

		config = _FW_CONFIG["v6" if ipv6 else "v4"]
		cmd = config["cmd"]
		host_mask = config["host_mask"]
		chain = client_iso_chain_name(interface_name, ipv6=ipv6)

		# Validate subnet
		try:
			safe_subnet = _validate_ip_or_subnet(subnet, "subnet")
		except ValueError as e:
			_log.error("CLIENT_ISO: %s", e)
			result.errors.append(str(e))
			return

		stg = client_iso_chain_name(interface_name, ipv6=ipv6, staging=True)

		async def _drop_jumps(target: str) -> None:
			# Cleanup only: not counted toward success/failure.
			for _ in range(MAX_STALE_RULES):
				code_del, _, _ = await run_wg_command(cmd, "-D", "FORWARD", "-i", interface_name, "-o", interface_name, "-j", target)
				if code_del != 0:
					return
			_log.warning("CLIENT_ISO: hit removal limit (%d) for chain %s", MAX_STALE_RULES, target)

		async def _discard(target: str) -> None:
			await _drop_jumps(target)
			await run_wg_command(cmd, "-F", target)
			await run_wg_command(cmd, "-X", target)

		if not isolated_ips:
			await _discard(stg)
			await _drop_jumps(chain)
			await _run_ignore(cmd, "-F", chain)
			await _run_ignore(cmd, "-X", chain)
			return

		# Atomic replacement: build the complete rule set in a staging chain and
		# only then switch FORWARD over. Any failure before the switch discards the
		# staging chain and leaves the live chain (and its isolation) untouched.
		await _discard(stg)
		failed_before = result.rules_failed
		await _run_ignore(cmd, "-N", stg)
		await _run_ignore(cmd, "-F", stg)
		ips: list[str] = []
		for ip in _sorted_ips(set(isolated_ips)):
			try:
				ips.append(_validate_ip_or_subnet(ip, "peer IP"))
			except ValueError as e:
				_log.error("CLIENT_ISO: %s", e)
				result.errors.append(str(e))
		if len(ips) != len(set(isolated_ips)):
			await _discard(stg)
			return
		for safe_ip in ips:
			if result.rules_failed > failed_before:
				break
			await _run_ignore(cmd, "-A", stg, "-s", f"{safe_ip}{host_mask}", "-d", safe_subnet, "-j", "DROP")
			await _run_ignore(cmd, "-A", stg, "-s", safe_subnet, "-d", f"{safe_ip}{host_mask}", "-j", "DROP")
		if result.rules_failed == failed_before:
			await _run_ignore(cmd, "-I", "FORWARD", "1", "-i", interface_name, "-o", interface_name, "-j", stg)
		if result.rules_failed > failed_before:
			await _discard(stg)
			return

		# Switched over. Retire the previous chain, then give the new one the
		# canonical name that PostUp/PostDown and cleanup know. A failed rename
		# leaves the staging chain live (still isolating) and is reported.
		await _drop_jumps(chain)
		await run_wg_command(cmd, "-F", chain)
		await run_wg_command(cmd, "-X", chain)
		await _run_ignore(cmd, "-E", stg, chain)

	# Apply for both IP versions
	await _apply_for_version(v4_subnet, isolated_v4, ipv6=False)
	await _apply_for_version(v6_subnet, isolated_v6, ipv6=True)

	result.applied = True
	return result


async def cleanup_client_isolation(
	interface_name: str,
	run_wg_command: Callable[..., Awaitable[tuple[int, str, str]]] | None = None,
) -> None:
	"""Remove client-isolation iptables chains for an interface.

	Callers must invoke this only after the interface was brought down successfully.
	Removing the chains earlier would leave a still-running interface without
	isolation, so this order is a safety invariant.
	"""
	# Validate interface name to prevent iptables argument injection
	if not _IFACE_RE.fullmatch(interface_name):
		_log.error("CLIENT_ISO cleanup: refusing invalid interface name: %r", interface_name)
		return

	# Import default run_wg_command if not provided
	if run_wg_command is None:
		from .wireguard_utils import run_wg_command as _run_wg_command

		run_wg_command = _run_wg_command

	for ipv6 in (False, True):
		config = _FW_CONFIG["v6" if ipv6 else "v4"]
		cmd = config["cmd"]
		# The staging chain can outlive a failed atomic swap, so remove it too.
		for chain in (client_iso_chain_name(interface_name, ipv6=ipv6), client_iso_chain_name(interface_name, ipv6=ipv6, staging=True)):
			# Remove all FORWARD jump rules pointing to our chain
			for _ in range(MAX_STALE_RULES):
				code, _, _ = await run_wg_command(cmd, "-D", "FORWARD", "-i", interface_name, "-o", interface_name, "-j", chain)
				if code != 0:
					break

			# Flush and delete the chain (ignore errors if chain doesn't exist)
			await run_wg_command(cmd, "-F", chain)
			await run_wg_command(cmd, "-X", chain)

	_log.debug("CLIENT_ISO cleanup completed for %s", interface_name)


async def shutdown_interface_fail_closed(
	interface_name: str,
	run_wg_command: Callable[..., Awaitable[tuple[int, str, str]]] | None = None,
) -> bool:
	"""Bring an interface down because its isolation could not be enforced.

	Returns True only when ``wg-quick down`` succeeded (isolation chains are then
	removed); False when the interface may still be running without isolation.
	"""
	if not _IFACE_RE.fullmatch(interface_name):
		return False
	if run_wg_command is None:
		from .wireguard_utils import run_wg_command as _run_wg_command

		run_wg_command = _run_wg_command
	from .wireguard_utils import wg_quick_down

	try:
		code, _, stderr = await asyncio.wait_for(wg_quick_down(interface_name, run_wg_command), timeout=_SHUTDOWN_TIMEOUT_SECONDS)
	except (TimeoutError, OSError) as exc:
		_log.error("CLIENT_ISO fail-closed shutdown of %s failed: %s", interface_name, exc)
		return False
	if code != 0:
		_log.error("CLIENT_ISO fail-closed shutdown of %s failed, it may run WITHOUT isolation: %s", interface_name, stderr)
		return False
	await cleanup_client_isolation(interface_name, run_wg_command)
	return True
