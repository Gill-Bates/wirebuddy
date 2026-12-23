#!/usr/bin/env python3
#
# app/api/wireguard_utils.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WireGuard utility functions."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import re
import sqlite3
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ..db.sqlite_settings import (
	get_enabled_blocklists,
)
from ..utils.config import WG_CONFIG_PATH

__all__ = [
	"APPLIED_SNAPSHOT_DIRNAME",
	"WgPeerDump",
	"applied_snapshot_path",
	"bytes_to_unit",
	"commit_applied_snapshot",
	"derive_public_key",
	"discard_applied_snapshot",
	"effective_use_adblocker",
	"filter_peer_blocklist_ids",
	"generate_keypair",
	"generate_preshared_key",
	"get_enabled_blocklist_ids",
	"has_applied_snapshot",
	"interface_is_up",
	"is_valid_wg_key",
	"parse_blocklist_ids",
	"parse_wg_show_dump",
	"read_config_for_snapshot",
	"run_wg_command",
	"safe_int",
	"safe_row_get",
	"select_display_unit",
	"settle_snapshot_after_failed_up",
	"validate_interface_name",
	"validate_keypair",
	"wg_quick_down",
	"wg_quick_down_target",
	"wg_quick_up",
	"wg_set_peer_with_psk",
	"write_secret_temp_file",
]

# Interface name validation regex.
# NOTE: More restrictive than Linux IFNAMSIZ (which allows almost anything up to 15 chars).
# This is intentional for security: only alphanumeric, underscore, hyphen, starting with letter.
_IFACE_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,14}$")

# WireGuard key validation regex (base64 with exact 32-byte decoded length).
# WireGuard keys are always 44 base64 chars with '=' padding.
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")

_KB = 1024
_MB = _KB**2
_GB = _KB**3

_log = logging.getLogger(__name__)

# Timeout for wg commands (seconds)
WG_COMMAND_TIMEOUT = 30

# Secondary timeout for process cleanup after kill (seconds)
_KILL_WAIT_TIMEOUT = 5


def _resolve_command_args(*args: str) -> tuple[str, ...]:
	"""Resolve command arguments for subprocess execution.

	Supported call styles:
	- ``run_wg_command("show", "all")`` -> executes ``wg show all``
	- ``run_wg_command("wg", "show", "all")`` -> executes as provided
	- ``run_wg_command("wg-quick", "up", "wg0")`` -> executes as provided
	- ``run_wg_command("iptables", ...)`` -> executes as provided
	"""
	if not args:
		raise ValueError("No command arguments provided")

	first = str(args[0]).strip()
	if not first:
		raise ValueError("Command must not be empty")

	# Explicit executable passed by caller (common in this codebase).
	explicit_bins = frozenset({"wg", "wg-quick", "iptables", "ip6tables", "ip", "nft"})
	if first in explicit_bins:
		return tuple(args)
	if "/" in first:
		candidate = Path(first)
		if candidate.name in explicit_bins and candidate.is_absolute():
			return tuple(args)
		raise ValueError(f"Unsupported command path: {first!r}")

	# Backward-compatible shorthand: assume WireGuard subcommand.
	return ("wg", *args)


def is_valid_interface_name(name: str) -> bool:
	"""Return whether a name follows the WireGuard interface naming rule."""
	return _IFACE_NAME_RE.fullmatch(name) is not None


def validate_interface_name(name: str) -> str:
	"""Validate interface name follows Linux naming rules and security constraints.

	Raises:
	        HTTPException: If name is invalid.
	"""
	if not is_valid_interface_name(name):
		raise HTTPException(
			status_code=400,
			detail="Invalid interface name. Must start with letter, max 15 chars, alphanumeric with - or _",
		)
	return name


def select_display_unit(max_bytes: float) -> str:
	"""Choose a readable byte unit for chart payloads."""
	if max_bytes >= _GB:
		return "GB"
	if max_bytes >= _MB:
		return "MB"
	if max_bytes >= _KB:
		return "KB"
	return "B"


def bytes_to_unit(value: float, unit: str) -> float:
	"""Convert bytes to selected display unit."""
	if unit == "GB":
		return value / _GB
	if unit == "MB":
		return value / _MB
	if unit == "KB":
		return value / _KB
	return value


def safe_int(value: str, default: int = 0) -> int:
	"""Safely convert string to int, returning default on failure."""
	try:
		return int(value) if value else default
	except ValueError, TypeError:
		return default


@dataclass
class WgPeerDump:
	"""Structured representation of a peer line from `wg show all dump`."""

	interface: str | None
	public_key: str
	endpoint_raw: str | None
	client_ip: str | None
	handshake_ts: int
	rx: int
	tx: int


def _extract_client_ip(endpoint_raw: str | None) -> str | None:
	"""Extract client IP from WireGuard endpoint string (handles IPv4/IPv6)."""
	if not endpoint_raw or endpoint_raw == "(none)":
		return None
	if endpoint_raw.startswith("["):
		# IPv6 format: [addr]:port
		return endpoint_raw.split("]")[0].lstrip("[")
	# IPv4 format: addr:port
	return endpoint_raw.rsplit(":", 1)[0]


def parse_wg_show_dump(stdout: str) -> list[WgPeerDump]:
	"""Parse `wg show all dump` output into structured peer records.

	Handles both output formats:
	- Format A (9 cols): iface, pubkey, psk, endpoint, allowed-ips, handshake, rx, tx, keepalive
	- Format B (8 cols): pubkey, psk, endpoint, allowed-ips, handshake, rx, tx, keepalive

	Interface header lines (5 cols) are tracked to provide context for format B.
	"""
	results: list[WgPeerDump] = []
	last_iface: str | None = None

	for line in stdout.splitlines():
		if not line:
			continue
		parts = line.split("\t")

		# Interface header (5 cols): iface, privkey, pubkey, listen_port, fwmark
		if 5 <= len(parts) < 8:
			last_iface = parts[0]
			continue

		# Determine format based on column count
		if len(parts) >= 9:
			# Format A: interface column present
			offset = 1
			iface = parts[0] or last_iface
		elif len(parts) >= 8:
			# Format B: no interface column (use last header)
			offset = 0
			iface = last_iface
		else:
			continue

		if iface:
			last_iface = iface

		pubkey = parts[offset]
		if not _WG_KEY_RE.fullmatch(pubkey):
			_log.warning("WG_DUMP_UNEXPECTED_FORMAT invalid pubkey in line: %r", line)
			continue

		endpoint_raw = parts[offset + 2]
		if endpoint_raw == "(none)":
			endpoint_raw = None

		results.append(
			WgPeerDump(
				interface=iface,
				public_key=pubkey,
				endpoint_raw=endpoint_raw,
				client_ip=_extract_client_ip(endpoint_raw),
				handshake_ts=safe_int(parts[offset + 4]),
				rx=safe_int(parts[offset + 5]),
				tx=safe_int(parts[offset + 6]),
			)
		)

	return results


def get_enabled_blocklist_ids(conn: sqlite3.Connection) -> list[str]:
	"""Return globally enabled blocklist IDs in registry order."""
	# Lazy import avoids module-level import cycle with DNS constants in some startup paths.
	from ..dns import constants as _dns_constants

	enabled_urls = {u for u in get_enabled_blocklists(conn) if u}
	return [bid for bid, meta in _dns_constants.BLOCKLIST_REGISTRY.items() if meta.get("url") in enabled_urls]


def filter_peer_blocklist_ids(
	blocklist_ids: list[str] | None,
	enabled_blocklist_ids: list[str],
) -> list[str] | None:
	"""Filter peer blocklist IDs to globally enabled IDs (preserve user order)."""
	if blocklist_ids is None:
		return None
	enabled_set = set(enabled_blocklist_ids)
	filtered: list[str] = []
	seen: set[str] = set()
	for bid in blocklist_ids:
		if bid in enabled_set and bid not in seen:
			filtered.append(bid)
			seen.add(bid)
	return filtered


async def _terminate_process(proc: asyncio.subprocess.Process) -> None:
	"""Kill a subprocess and reap it, logging if it refuses to exit."""
	if proc.returncode is not None:
		return
	try:
		proc.kill()
	except ProcessLookupError:
		return
	try:
		await asyncio.wait_for(proc.wait(), timeout=_KILL_WAIT_TIMEOUT)
	except TimeoutError:
		_log.critical("WG_PROCESS_DID_NOT_EXIT pid=%s", proc.pid)


async def _run_subprocess(
	cmd: tuple[str, ...],
	*,
	stdin_data: bytes | None = None,
	timeout: int = WG_COMMAND_TIMEOUT,
) -> tuple[int, str, str]:
	"""Shared subprocess runner with timeout and cleanup."""
	try:
		proc = await asyncio.create_subprocess_exec(
			*cmd,
			stdin=asyncio.subprocess.PIPE if stdin_data is not None else None,
			stdout=asyncio.subprocess.PIPE,
			stderr=asyncio.subprocess.PIPE,
		)
		try:
			stdout_bytes, stderr_bytes = await asyncio.wait_for(
				proc.communicate(input=stdin_data),
				timeout=timeout,
			)
			return (
				proc.returncode if proc.returncode is not None else 1,
				stdout_bytes.decode("utf-8", errors="replace"),
				stderr_bytes.decode("utf-8", errors="replace"),
			)
		except TimeoutError:
			await _terminate_process(proc)
			return 1, "", f"Command timed out after {timeout}s"
		except asyncio.CancelledError:
			# An outer wait_for/task cancellation must not orphan a privileged
			# wg/wg-quick/ip/nft child. Reap it through the same cleanup path
			# before propagating.
			await _terminate_process(proc)
			raise
	except FileNotFoundError:
		_log.error("WG_BINARY_NOT_FOUND cmd=%s", cmd[0])
		return 1, "", f"Command not found: {cmd[0]}"
	except OSError as exc:
		_log.exception("WG_COMMAND_OS_ERROR cmd=%s", cmd)
		return 1, "", str(exc)


async def run_wg_command(
	*args: str,
	stdin_data: str | None = None,
	timeout: int = WG_COMMAND_TIMEOUT,
) -> tuple[int, str, str]:
	"""Run a WireGuard (or related) command with optional stdin input.

	Accepts the same shorthand as ``_resolve_command_args``.
	"""
	cmd = _resolve_command_args(*args)
	return await _run_subprocess(
		cmd,
		stdin_data=stdin_data.encode("utf-8") if stdin_data is not None else None,
		timeout=timeout,
	)


async def _run_wg_or_raise(
	*args: str,
	stdin_data: str | None = None,
	detail: str,
	log_tag: str = "WG_CMD_FAILED",
	timeout: int = WG_COMMAND_TIMEOUT,
) -> str:
	"""Run a WireGuard command and raise HTTPException(500) if it fails."""
	code, out, err = await run_wg_command(*args, stdin_data=stdin_data, timeout=timeout)
	if code != 0 or not out:
		_log.error("%s cmd=%s stderr=%s", log_tag, args, err.strip())
		raise HTTPException(status_code=500, detail=detail)
	return out.strip()


def write_secret_temp_file(
	directory: str | os.PathLike[str] | None,
	data: bytes,
	*,
	prefix: str = "tmp",
	suffix: str = ".tmp",
) -> str:
	"""Write ``data`` to a new 0600 temp file and return its path.

	The write is complete or raises; on any failure the file is removed again,
	so no key material is left behind.
	"""
	fd, path = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=suffix)
	try:
		with os.fdopen(fd, "wb") as fh:
			os.fchmod(fh.fileno(), 0o600)
			fh.write(data)
	except BaseException:
		with contextlib.suppress(OSError):
			Path(path).unlink()
		raise
	return path


class _AbandonableSecretFile:
	"""Secret temp file whose cleanup never depends on the event loop.

	The worker thread either hands the path to the caller or, when the caller
	was cancelled meanwhile, removes the file itself.
	"""

	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._abandoned = False
		self.path: str | None = None

	def write(self, data: bytes) -> str | None:
		path = write_secret_temp_file(None, data, prefix="wg_psk_", suffix=".key")
		with self._lock:
			if not self._abandoned:
				self.path = path
				return path
		Path(path).unlink(missing_ok=True)
		return None

	def abandon(self) -> None:
		with self._lock:
			self._abandoned = True
			path, self.path = self.path, None
		if path is not None:
			Path(path).unlink(missing_ok=True)


async def wg_set_peer_with_psk(
	interface: str,
	public_key: str,
	allowed_ips: str,
	preshared_key: str,
	timeout: int = WG_COMMAND_TIMEOUT,
) -> tuple[int, str, str]:
	"""Add a WireGuard peer with a preshared key using a secure temp file.

	WireGuard's `wg set ... preshared-key /dev/stdin` does not work reliably
	in container environments because it tries to fopen("/dev/stdin") rather
	than reading from the actual stdin pipe. This function uses a secure
	temporary file with restrictive permissions instead.
	"""
	secret = _AbandonableSecretFile()
	try:
		tmp_path = await asyncio.to_thread(secret.write, preshared_key.encode("utf-8"))
	except BaseException:
		secret.abandon()
		raise
	try:
		return await run_wg_command(
			"wg",
			"set",
			interface,
			"peer",
			public_key,
			"allowed-ips",
			allowed_ips,
			"preshared-key",
			tmp_path,
			timeout=timeout,
		)
	finally:
		if tmp_path is not None:
			# missing_ok replaces the exists()-then-unlink pair, which was also a
			# race: the file could vanish between the two calls.
			await asyncio.to_thread(Path(tmp_path).unlink, missing_ok=True)


async def generate_keypair() -> tuple[str, str]:
	"""Generate WireGuard private/public key pair."""
	privkey = await _run_wg_or_raise(
		"genkey",
		detail="Failed to generate private key",
		log_tag="WG_GENKEY_FAILED",
	)
	pubkey = await _run_wg_or_raise(
		"pubkey",
		stdin_data=privkey,
		detail="Failed to derive public key",
		log_tag="WG_PUBKEY_FAILED",
	)
	return privkey, pubkey


async def generate_preshared_key() -> str:
	"""Generate WireGuard preshared key."""
	return await _run_wg_or_raise(
		"genpsk",
		detail="Failed to generate PSK",
		log_tag="WG_GENPSK_FAILED",
	)


async def derive_public_key(private_key: str) -> str:
	"""Derive public key from a private key using WireGuard's pubkey command.

	Raises:
	        HTTPException: If derivation fails.
	"""
	return await _run_wg_or_raise(
		"pubkey",
		stdin_data=private_key.strip(),
		detail="Failed to derive public key",
		log_tag="WG_DERIVE_PUBKEY_FAILED",
	)


def effective_use_adblocker(value: object) -> bool:
	"""Return the effective ad-blocker flag; NULL means the schema default (on)."""
	return True if value is None else bool(value)


def is_valid_wg_key(key: str) -> bool:
	"""Validate WireGuard key format: base64-encoded 32-byte key.

	WireGuard keys must be exactly 32 bytes, which encodes to 44 base64 chars
	with mandatory '=' padding.
	"""
	key = key.strip()
	# Quick regex check first (faster than base64 decode for invalid input)
	if not _WG_KEY_RE.fullmatch(key):
		return False
	# Actually decode and verify length
	try:
		return len(base64.b64decode(key, validate=True)) == 32
	except ValueError:  # binascii.Error
		return False


async def validate_keypair(private_key: str, public_key: str) -> None:
	"""Validate WireGuard keypair format and derivation.

	Raises:
	        HTTPException: If keys are invalid or don't match.
	"""
	if not is_valid_wg_key(private_key):
		raise HTTPException(status_code=422, detail="Invalid private key format")
	if not is_valid_wg_key(public_key):
		raise HTTPException(status_code=422, detail="Invalid public key format")

	# Verify public key derives from private key
	derived_pub = await derive_public_key(private_key)
	if derived_pub != public_key.strip():
		raise HTTPException(status_code=422, detail="Public key does not match private key")


def parse_blocklist_ids(raw: str | None) -> list[str] | None:
	"""Parse blocklist_ids JSON column, returning None on missing/invalid data."""
	if not raw:
		return None
	try:
		parsed = json.loads(raw)
		return parsed if isinstance(parsed, list) else None
	except json.JSONDecodeError, TypeError:
		return None


def safe_row_get(row: sqlite3.Row, key: str, default: Any = None) -> Any:
	"""Safely get a column from a Row, returning default if missing."""
	try:
		return row[key]
	except KeyError, IndexError:
		return default


# ---------------------------------------------------------------------------
# Applied-configuration snapshot
#
# wg-quick derives the interface name from the config file's basename and only
# accepts a path ending in "<name>.conf" (`^[a-zA-Z0-9_=+.-]{1,15}\.conf$` on the
# last path component). The snapshot therefore keeps the file name and lives in
# a private sub-directory instead of getting a suffix such as ".conf.applied".
# ---------------------------------------------------------------------------

APPLIED_SNAPSHOT_DIRNAME = ".applied"
_WG_QUICK_CONF_RE = re.compile(r"[a-zA-Z0-9_=+.-]{1,15}")


def applied_snapshot_path(name: str, config_path: Path | None = None) -> Path:
	"""Return the snapshot path ``<config>/.applied/<name>.conf`` for a valid interface name."""
	if not is_valid_interface_name(name) or _WG_QUICK_CONF_RE.fullmatch(name) is None:
		raise ValueError(f"Invalid interface name for snapshot: {name!r}")
	return (config_path or WG_CONFIG_PATH) / APPLIED_SNAPSHOT_DIRNAME / f"{name}.conf"


def read_config_for_snapshot(name: str, config_path: Path | None = None) -> bytes | None:
	"""Read the live ``<name>.conf`` that ``wg-quick up`` is about to apply (None if missing)."""
	try:
		return ((config_path or WG_CONFIG_PATH) / f"{name}.conf").read_bytes()
	except OSError:
		return None


def commit_applied_snapshot(name: str, data: bytes, config_path: Path | None = None) -> Path:
	"""Atomically store ``data`` as the 0600 snapshot of the configuration applied by ``wg-quick up``."""
	target = applied_snapshot_path(name, config_path)
	target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
	target.parent.chmod(0o700)
	tmp = write_secret_temp_file(target.parent, data, suffix=".tmp")
	try:
		Path(tmp).replace(target)
	except BaseException:
		with contextlib.suppress(OSError):
			Path(tmp).unlink()
		raise
	return target


def discard_applied_snapshot(name: str, config_path: Path | None = None) -> None:
	"""Remove the snapshot of an interface that is no longer running (missing file is fine)."""
	try:
		path = applied_snapshot_path(name, config_path)
	except ValueError:
		return
	try:
		path.unlink(missing_ok=True)
	except OSError as exc:
		_log.warning("APPLIED_SNAPSHOT_REMOVE_FAILED name=%s error=%s", name, exc)


def has_applied_snapshot(name: str, config_path: Path | None = None) -> bool:
	"""Whether a usable (regular, non-symlink) snapshot exists for ``name``."""
	try:
		path = applied_snapshot_path(name, config_path)
	except ValueError:
		return False
	return path.is_file() and not path.is_symlink()


def wg_quick_down_target(name: str, config_path: Path | None = None) -> str:
	"""Argument for ``wg-quick down``: the snapshot path while one exists, else the plain name."""
	if has_applied_snapshot(name, config_path):
		return str(applied_snapshot_path(name, config_path))
	return name


async def interface_is_up(name: str, run: Any = None) -> bool | None:
	"""Whether ``wg show interfaces`` lists ``name``; None when the state cannot be determined."""
	run = run or run_wg_command
	try:
		code, out, _ = await run("wg", "show", "interfaces")
	except Exception as exc:
		_log.warning("INTERFACE_STATE_UNKNOWN name=%s error=%s", name, exc)
		return None
	if code != 0:
		return None
	return name in out.split()


async def settle_snapshot_after_failed_up(
	name: str,
	data: bytes | None,
	*,
	is_up: bool | None,
	config_path: Path | None = None,
) -> None:
	"""Align the snapshot with the real interface state after a failed or timed-out ``wg-quick up``.

	An interface that is up runs the hooks of ``data``; one that is not up needs no
	snapshot. An unknown state leaves any existing snapshot alone.
	"""
	if is_up and data is not None:
		try:
			await asyncio.to_thread(commit_applied_snapshot, name, data, config_path)
		except (OSError, ValueError) as exc:
			_log.error("APPLIED_SNAPSHOT_FAILED name=%s error=%s", name, exc)
			await asyncio.to_thread(discard_applied_snapshot, name, config_path)
	elif is_up is False:
		await asyncio.to_thread(discard_applied_snapshot, name, config_path)


async def wg_quick_up(name: str, run: Any = None, config_path: Path | None = None) -> tuple[int, str, str]:
	"""Run ``wg-quick up`` and keep a snapshot of the configuration it read.

	The file is read before the command so a PATCH racing the start cannot leak
	newer hooks into the snapshot. After a failed or timed-out ``up`` of an interface
	that was down, the real state decides: up keeps the new snapshot, not up drops it.
	"""
	run = run or run_wg_command
	data = await asyncio.to_thread(read_config_for_snapshot, name, config_path)
	# A failed up on an interface that already runs changes nothing: its snapshot stays valid.
	was_up = await interface_is_up(name, run)
	try:
		result = await run("wg-quick", "up", name)
	except Exception:
		if was_up is False:
			await settle_snapshot_after_failed_up(name, data, is_up=await interface_is_up(name, run), config_path=config_path)
		raise
	if result[0] != 0:
		if was_up is False:
			await settle_snapshot_after_failed_up(name, data, is_up=await interface_is_up(name, run), config_path=config_path)
		return result
	try:
		if data is None:
			raise OSError("config file missing")
		await asyncio.to_thread(commit_applied_snapshot, name, data, config_path)
	except (OSError, ValueError) as exc:
		# A stale snapshot would later tear down with outdated hooks: drop it.
		_log.error("APPLIED_SNAPSHOT_FAILED name=%s error=%s", name, exc)
		await asyncio.to_thread(discard_applied_snapshot, name, config_path)
	return result


async def wg_quick_down(name: str, run: Any = None, config_path: Path | None = None) -> tuple[int, str, str]:
	"""Run ``wg-quick down`` against the applied snapshot (if any); drop it after a successful down."""
	run = run or run_wg_command
	target = await asyncio.to_thread(wg_quick_down_target, name, config_path)
	result = await run("wg-quick", "down", target)
	if result[0] == 0:
		await asyncio.to_thread(discard_applied_snapshot, name, config_path)
	return result
