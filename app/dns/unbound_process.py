#!/usr/bin/env python3
#
# app/dns/unbound_process.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Unbound DNS process management (start, stop, restart, reload)."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import inspect
import ipaddress
import logging
import os
import re
import signal
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from ..utils.binaries import first_executable
from .unbound_constants import UNBOUND_CONF, UNBOUND_PID_FILE, atomic_write_text, run_exec

_log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_START_TIMEOUT = 3.0  # seconds
_START_POLL_INTERVAL = 0.15  # seconds
_START_STABLE_SECONDS = 0.5  # seconds
_KILL_POLL_INTERVAL = 0.15  # seconds
_IS_RUNNING_CACHE_TTL = 5.0  # seconds
_RESOLV_CONF = Path("/etc/resolv.conf")
_RESOLV_MANAGED_MARKER = "# Configured by WireBuddy for local Unbound DNS"


# ---------------------------------------------------------------------------
# Binary Availability Check
# ---------------------------------------------------------------------------

# Fixed absolute-path allowlists for the DNS binaries. A resolver that manages
# port 53, /etc/unbound and resolv.conf must never be launched by a bare name
# resolved through $PATH, so resolution is fail-closed: no trusted path -> the
# binary counts as unavailable and the caller refuses to start.
_UNBOUND_BIN_CANDIDATES = (
	Path("/usr/sbin/unbound"),
	Path("/usr/bin/unbound"),
	Path("/sbin/unbound"),
	Path("/bin/unbound"),
)
_UNBOUND_CHECKCONF_BIN_CANDIDATES = (
	Path("/usr/sbin/unbound-checkconf"),
	Path("/usr/bin/unbound-checkconf"),
	Path("/sbin/unbound-checkconf"),
	Path("/bin/unbound-checkconf"),
)
_PGREP_BIN_CANDIDATES = (
	Path("/usr/bin/pgrep"),
	Path("/bin/pgrep"),
)
_SS_BIN_CANDIDATES = (
	Path("/usr/sbin/ss"),
	Path("/usr/bin/ss"),
	Path("/sbin/ss"),
	Path("/bin/ss"),
)

# Cached result of unbound installation check (None = not yet checked)
_unbound_installed: bool | None = None
# Resolved absolute paths from the last detection (None until resolved/when missing).
_unbound_bin: str | None = None
_unbound_checkconf_bin: str | None = None


def is_unbound_installed(*, refresh: bool = False) -> bool:
	"""Check if unbound binaries are available on the system.

	Resolves ``unbound`` and ``unbound-checkconf`` to absolute paths from a fixed
	allowlist and stores them for the start/checkconf paths to use. Fail-closed:
	if either cannot be resolved to a trusted absolute path, unbound counts as not
	installed. Result is cached after first check unless ``refresh=True``.
	"""
	global _unbound_installed, _unbound_bin, _unbound_checkconf_bin
	if refresh or _unbound_installed is None:
		_unbound_bin = first_executable(_UNBOUND_BIN_CANDIDATES)
		_unbound_checkconf_bin = first_executable(_UNBOUND_CHECKCONF_BIN_CANDIDATES)
		_unbound_installed = _unbound_bin is not None and _unbound_checkconf_bin is not None
		if not _unbound_installed:
			_log.warning("DNS_INIT unbound not installed at a trusted path, DNS features disabled")
	return _unbound_installed


def _should_manage_resolv_conf() -> bool:
	"""Return True when WireBuddy should mutate /etc/resolv.conf."""
	value = os.getenv("WIREBUDDY_MANAGE_RESOLV_CONF", "0").strip().lower()
	return value in {"1", "true", "yes", "on"}


def _is_valid_ip(addr: str) -> bool:
	"""Validate that addr is a well-formed IPv4 or IPv6 address."""
	try:
		ipaddress.ip_address(addr)
		return True
	except ValueError:
		return False


def _resolv_conf_has_nameserver(content: str, dns_ip: str) -> bool:
	"""Return True if *content* already has a `nameserver <dns_ip>` line.

	Parses line-by-line and compares the address as a full whitespace-
	delimited token, so "nameserver 10.0.0.1" does not falsely match an
	existing "nameserver 10.0.0.10" line (plain substring containment would).
	"""
	for raw_line in content.splitlines():
		parts = raw_line.split()
		if len(parts) == 2 and parts[0] == "nameserver" and parts[1] == dns_ip:
			return True
	return False


def _configure_resolv_conf(wg_dns_ip: str | None = None) -> None:
	"""Configure /etc/resolv.conf to use local Unbound resolver.

	This ensures the container itself (not just VPN clients) can resolve DNS
	via the local Unbound instance. Required for update checks, blocklist
	downloads, and other outbound connections.

	Args:
		wg_dns_ip: WireGuard interface IP where Unbound is listening.
		           If None, reads from unbound.conf to find the first interface IP.
	"""
	# Determine which IP to use for DNS resolution
	dns_ip = wg_dns_ip
	if not dns_ip:
		# Try to read from unbound.conf to find the first interface IP
		try:
			if UNBOUND_CONF.exists():
				for raw_config_line in UNBOUND_CONF.read_text(encoding="utf-8").splitlines():
					config_line = raw_config_line.strip()
					# Skip comments and non-interface lines
					if config_line.startswith("#") or not config_line.startswith("interface:"):
						continue
					# Handle 'interface: 10.13.13.1@53' and inline comments
					ip = config_line.split(":", 1)[1].strip().split("@")[0].split("#")[0].strip()
					# Skip localhost (would conflict with host DNS)
					if ip and ip not in ("127.0.0.1", "::1"):
						dns_ip = ip
						break
		except Exception as exc:
			_log.debug("DNS_RESOLV failed to read unbound.conf: %s", exc)

	if not dns_ip:
		_log.debug("DNS_RESOLV no WireGuard DNS IP available, skipping resolv.conf config")
		return

	# Validate IP format before writing to prevent injection attacks
	if not _is_valid_ip(dns_ip):
		_log.debug("DNS_RESOLV invalid IP %r, skipping resolv.conf config", dns_ip)
		return

	try:
		# Read current content to check if already configured
		current = ""
		if _RESOLV_CONF.exists():
			current = _RESOLV_CONF.read_text(encoding="utf-8", errors="replace")

		# Only update if not already pointing to our DNS IP. Parsed line-by-line
		# with the address compared as a full token — a plain substring check
		# (e.g. "nameserver 10.0.0.1" in "nameserver 10.0.0.10") would produce
		# a false positive and skip configuring the intended resolver.
		if _resolv_conf_has_nameserver(current, dns_ip):
			_log.debug("DNS_RESOLV /etc/resolv.conf already configured for %s", dns_ip)
			return

		# Backup current resolv.conf for restoration on stop. A failed backup
		# must block the destructive overwrite below: without a backup,
		# _restore_resolv_conf() has nothing to restore from on stop(), so
		# writing anyway would permanently lose the original resolver state.
		backup_path = _RESOLV_CONF.with_suffix(".conf.backup")
		if not backup_path.exists() and current.strip():
			try:
				atomic_write_text(backup_path, current)
			except Exception as exc:
				_log.warning("DNS_RESOLV failed to backup resolv.conf, skipping resolver override: %s", exc)
				return

		# Write new resolv.conf with WireGuard DNS
		# Preserve search domains if present
		lines = [_RESOLV_MANAGED_MARKER, f"nameserver {dns_ip}"]
		lines.extend(stripped for stripped in (raw.strip() for raw in current.splitlines()) if stripped.startswith(("search ", "domain ")))

		atomic_write_text(_RESOLV_CONF, "\n".join(lines) + "\n")
		_log.info("DNS_RESOLV configured /etc/resolv.conf to use %s", dns_ip)
	except PermissionError:
		_log.debug("DNS_RESOLV cannot write /etc/resolv.conf (read-only filesystem)")
	except OSError as exc:
		# EBUSY is expected in Docker host networking when resolv.conf is a mount
		if exc.errno == errno.EBUSY:
			_log.debug("DNS_RESOLV /etc/resolv.conf is mounted (host networking), skipping")
		else:
			_log.warning("DNS_RESOLV failed to configure /etc/resolv.conf: %s", exc)
	except Exception as exc:
		_log.warning("DNS_RESOLV failed to configure /etc/resolv.conf: %s", exc)


# ---------------------------------------------------------------------------
# Process State
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _RunningState:
	"""State tracking for is_running() cache."""

	last_check: float = 0.0
	last_result: bool = False

	def invalidate(self) -> None:
		"""Force re-check on next is_running() call."""
		self.last_check = 0.0

	def is_stale(self, ttl: float = _IS_RUNNING_CACHE_TTL) -> bool:
		"""Check if cached result has expired."""
		return time.monotonic() - self.last_check >= ttl

	def update(self, result: bool) -> None:
		"""Update cache with new result."""
		self.last_result = result
		self.last_check = time.monotonic()


# Process handle for unbound daemon (to prevent zombie processes)
_unbound_proc: asyncio.subprocess.Process | None = None
_supervisor_task: asyncio.Task | None = None
_running_state = _RunningState()
_intentional_stop: bool = False  # Flag to suppress supervisor warnings during restart

# Lock for all state-changing operations to prevent race conditions
_proc_lock = asyncio.Lock()
# Lock for status checks to avoid parallel pgrep storms when cache expires
_is_running_lock = asyncio.Lock()


# ---------------------------------------------------------------------------
# PID Management
# ---------------------------------------------------------------------------


def _read_unbound_pid() -> int | None:
	"""Read and parse unbound PID file."""
	try:
		raw = UNBOUND_PID_FILE.read_text(encoding="utf-8").strip()
		if not raw.isdigit():
			return None
		return int(raw)
	except FileNotFoundError:
		return None
	except OSError as exc:
		_log.debug("DNS_PID failed to read PID file: %s", exc)
		return None


def _pid_is_running(pid: int) -> bool:
	"""Return True if the PID currently exists."""
	if pid <= 0:
		return False
	try:
		os.kill(pid, 0)
		return True
	except ProcessLookupError:
		return False
	except PermissionError:
		# Process exists but belongs to another user.
		# Relevant for is_running(); _kill_pid will fail gracefully.
		return True
	except Exception:
		return False


def _pid_name_is_unbound(pid: int, *, fail_open: bool = False) -> bool:
	"""Return True if PID belongs to unbound based on /proc process name."""
	if not _pid_is_running(pid):
		return False
	try:
		comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
		return comm == "unbound"
	except Exception:
		return fail_open


def _pid_uses_wirebuddy_config(pid: int) -> bool:
	"""Return True if pid is unbound started with WireBuddy's config path."""
	if not _pid_name_is_unbound(pid, fail_open=False):
		return False
	try:
		raw = Path(f"/proc/{pid}/cmdline").read_bytes()
	except OSError:
		return False

	args = [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]
	if not args:
		return False

	conf_path = str(UNBOUND_CONF)
	return conf_path in args


async def _find_wirebuddy_unbound_pids() -> list[int]:
	"""Find running unbound PIDs that use WireBuddy's config."""
	pgrep_bin = first_executable(_PGREP_BIN_CANDIDATES)
	if pgrep_bin is None:
		return []
	code, stdout, _ = await run_exec(pgrep_bin, "-x", "unbound")
	if code != 0:
		return []

	pids: list[int] = []
	for line in stdout.strip().splitlines():
		text = line.strip()
		if not text.isdigit():
			continue
		pid = int(text)
		if _pid_uses_wirebuddy_config(pid):
			pids.append(pid)
	return pids


def _remove_stale_pid_file() -> None:
	"""Delete unbound PID file when it points to a dead process."""
	pid = _read_unbound_pid()
	if pid and _pid_is_running(pid):
		return
	try:
		UNBOUND_PID_FILE.unlink(missing_ok=True)
	except Exception as exc:
		_log.debug("DNS_PID failed to remove stale PID file: %s", exc)


async def _reap_managed_proc() -> None:
	"""Wait for managed unbound proc and clear the handle."""
	global _unbound_proc, _supervisor_task
	if _unbound_proc is None:
		return
	try:
		await _unbound_proc.wait()
	except Exception as exc:
		_log.debug("DNS_REAP exception during wait: %s", exc)
	_unbound_proc = None
	if _supervisor_task is not None:
		if not _supervisor_task.done():
			_supervisor_task.cancel()
			with contextlib.suppress(asyncio.CancelledError, Exception):
				await _supervisor_task
		_supervisor_task = None


async def _kill_pid(pid: int, *, timeout: float = 3.0) -> bool:
	"""SIGTERM then SIGKILL an unbound PID; returns True when no longer running."""
	if not _pid_is_running(pid):
		return True

	if not _pid_uses_wirebuddy_config(pid):
		_log.warning("DNS_STOP refusing to kill unmanaged unbound pid=%s", pid)
		return False

	try:
		os.kill(pid, signal.SIGTERM)
	except ProcessLookupError:
		return True
	except Exception as exc:
		_log.debug("DNS_STOP failed to SIGTERM pid=%s: %s", pid, exc)
		return False

	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline:
		if not _pid_is_running(pid):
			return True
		await asyncio.sleep(_KILL_POLL_INTERVAL)

	if not _pid_uses_wirebuddy_config(pid):
		_log.warning("DNS_STOP refusing SIGKILL for unmanaged or reused pid=%s", pid)
		return False

	try:
		os.kill(pid, signal.SIGKILL)
	except ProcessLookupError:
		return True
	except Exception as exc:
		_log.debug("DNS_STOP failed to SIGKILL pid=%s: %s", pid, exc)

	# Brief poll after SIGKILL for slow process termination
	kill_deadline = time.monotonic() + 1.0
	while time.monotonic() < kill_deadline:
		if not _pid_is_running(pid):
			return True
		await asyncio.sleep(_KILL_POLL_INTERVAL)
	return not _pid_is_running(pid)


# ---------------------------------------------------------------------------
# Running State
# ---------------------------------------------------------------------------


def invalidate_running_cache() -> None:
	"""Force the next is_running() call to re-check (after start/stop).

	NOTE: Not concurrency-safe in general, but safe in single-threaded asyncio
	because the mutation (setting a float) happens atomically between await points.
	External callers should prefer using start()/stop() which handle cache
	invalidation automatically under _proc_lock.
	"""
	_running_state.invalidate()


async def is_running() -> bool:
	"""Check if unbound is running (cached for 5 s to avoid subprocess spam).

	Fast path: PID file + os.kill(pid, 0) — no subprocess, ~0 ms.
	Slow path (fallback): pgrep — only when PID file is missing/stale.
	Both results are cached for ``_IS_RUNNING_CACHE_TTL`` seconds so that
	parallel requests (dashboard, peer list, QR, config) don't each spawn
	their own pgrep subprocess.
	"""
	if not _running_state.is_stale():
		return _running_state.last_result

	async with _is_running_lock:
		if not _running_state.is_stale():
			return _running_state.last_result

		# Fast path: PID file check with managed-config verification
		pid = _read_unbound_pid()
		if pid and _pid_uses_wirebuddy_config(pid):
			_running_state.update(True)
			return True

		# Slow path: pgrep fallback (only when PID file is absent/stale)
		_remove_stale_pid_file()
		result = bool(await _find_wirebuddy_unbound_pids())
		_running_state.update(result)
		return result


# ---------------------------------------------------------------------------
# Supervisor Task
# ---------------------------------------------------------------------------


async def _supervise_unbound() -> None:
	"""Background task: reap managed unbound process on unexpected exit."""
	global _unbound_proc, _supervisor_task, _intentional_stop
	proc = _unbound_proc
	if proc is None:
		_supervisor_task = None
		return
	try:
		await proc.wait()
	except Exception as exc:
		_log.debug("DNS_SUPERVISOR proc.wait() error: %s", exc)
	# Acquire lock to safely clear the handle
	try:
		async with _proc_lock:
			# Only clear handle if it's still the same process we're supervising
			if _unbound_proc is proc:
				_unbound_proc = None
				invalidate_running_cache()
				# Don't warn if this was an intentional stop (via restart())
				if not _intentional_stop:
					_log.warning(
						"DNS_SUPERVISOR unbound exited unexpectedly (code=%s)",
						proc.returncode,
					)
				_intentional_stop = False  # Reset flag
	except asyncio.CancelledError:
		_log.debug("DNS_SUPERVISOR task cancelled (expected during stop/restart)")
		raise
	if _supervisor_task is asyncio.current_task():
		_supervisor_task = None


def _ensure_supervisor_task() -> None:
	"""Start (or restart) supervisor task for current managed process."""
	global _supervisor_task
	if _supervisor_task is not None and not _supervisor_task.done():
		return
	_supervisor_task = asyncio.create_task(
		_supervise_unbound(),
		name="unbound-supervisor",
	)


# ---------------------------------------------------------------------------
# Listen Socket Preflight
# ---------------------------------------------------------------------------

# Matches the users:(("name",pid=123,fd=4)) column of `ss -p`.
_SS_USERS_RE = re.compile(r'\(\("([^"]+)",pid=(\d+)')


def _parse_listen_sockets(conf_text: str) -> tuple[list[str], int]:
	"""Extract the (interface IPs, port) unbound is configured to bind."""
	ips: list[str] = []
	port = 53
	for raw_line in conf_text.splitlines():
		line = raw_line.strip()
		if line.startswith("#"):
			continue
		if line.startswith("interface:"):
			# Split on the first colon only - IPv6 literals contain colons.
			value = line.split(":", 1)[1].strip().split("@")[0].split("#")[0].strip()
			if value:
				ips.append(value)
		elif line.startswith("port:"):
			value = line.split(":", 1)[1].strip().split("#")[0].strip()
			if value.isdigit():
				port = int(value)
	return ips, port


def _probe_listen_socket(ip: str, port: int) -> str | None:
	"""Return a conflict description if ip:port cannot be bound, else None.

	A real bind() is used rather than parsing `ss` output: it answers exactly
	the question that matters - will unbound's own bind succeed - and requires
	no reasoning about wildcard vs. host-specific binds, IPv4-mapped IPv6 or
	SO_REUSEPORT sharing. The socket options mirror the generated config
	(so-reuseport: yes) so the probe cannot disagree with unbound.
	"""
	try:
		family = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
	except ValueError:
		return None

	for sock_type, proto in ((socket.SOCK_DGRAM, "UDP"), (socket.SOCK_STREAM, "TCP")):
		try:
			with socket.socket(family, sock_type) as sock:
				with contextlib.suppress(OSError):
					sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
				if family == socket.AF_INET6:
					with contextlib.suppress(OSError):
						sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
				sock.bind((ip, port))
		except OSError as exc:
			if exc.errno == errno.EADDRNOTAVAIL:
				# Interface not up yet (wg0 may start later) - not a port conflict.
				_log.debug("DNS_PREFLIGHT %s:%d not assigned to any interface yet", ip, port)
				return None
			if exc.errno == errno.EADDRINUSE:
				return f"{proto} {ip}:{port} is already in use"
			if exc.errno in (errno.EACCES, errno.EPERM):
				return f"{proto} {ip}:{port} bind denied - is CAP_NET_BIND_SERVICE granted?"
			return f"{proto} {ip}:{port} bind failed: {exc}"
	return None


async def _describe_port_users(port: int) -> str:
	"""Best-effort: name the processes holding *port*, for the error message."""
	ss_bin = first_executable(_SS_BIN_CANDIDATES)
	if ss_bin is None:
		return ""
	code, stdout, _ = await run_exec(ss_bin, "-lntupnH", f"sport = :{port}", timeout=5.0)
	if code != 0 or not stdout.strip():
		return ""
	holders: list[str] = []
	for name, pid in _SS_USERS_RE.findall(stdout):
		entry = f"{name} (pid {pid})"
		if entry not in holders:
			holders.append(entry)
	return ", ".join(holders)


async def _preflight_listen_sockets() -> str | None:
	"""Return an error message when unbound's configured sockets are taken.

	Turns the bare "exit code 1" a failed unbound start would otherwise report
	into an actionable reason naming the address and the offending process.
	"""
	try:
		conf_text = UNBOUND_CONF.read_text(encoding="utf-8")
	except OSError as exc:
		_log.debug("DNS_PREFLIGHT could not read %s: %s", UNBOUND_CONF, exc)
		return None

	ips, port = _parse_listen_sockets(conf_text)
	if not ips:
		return None

	conflicts = await asyncio.to_thread(lambda: [msg for msg in (_probe_listen_socket(ip, port) for ip in ips) if msg])
	if not conflicts:
		_log.debug("DNS_PREFLIGHT %d listen socket(s) on port %d are free", len(ips), port)
		return None

	holders = await _describe_port_users(port)
	detail = f" - port {port} held by: {holders}" if holders else ""
	return f"{'; '.join(conflicts)}{detail}"


# ---------------------------------------------------------------------------
# Process Control (Internal Implementations)
# ---------------------------------------------------------------------------


async def _start_impl() -> tuple[bool, str]:
	"""Start unbound (internal implementation without lock)."""
	from .unbound_config import write_config  # Avoid circular import

	if not is_unbound_installed():
		return False, "Unbound is not installed"

	global _unbound_proc
	invalidate_running_cache()

	# Reap stale managed process from previous run
	if _unbound_proc is not None and _unbound_proc.returncode is not None:
		await _reap_managed_proc()

	if await is_running():
		return True, "Unbound is already running"

	# Without a listen address generate_config fails closed, so a missing config
	# refuses the start here instead of binding localhost next to the host DNS.
	if not UNBOUND_CONF.exists():
		try:
			write_config(listen_addrs_ipv4=[])
		except Exception as exc:
			return False, f"Failed to write initial config: {exc}"

	# First check config is valid (30s timeout for large blocklists).
	# is_unbound_installed() above resolved both absolute paths; guard anyway so
	# a resolution gap fails closed instead of falling back to a bare name.
	if _unbound_checkconf_bin is None or _unbound_bin is None:
		return False, "Unbound binaries not found at a trusted path"
	code, _, stderr = await run_exec(_unbound_checkconf_bin, str(UNBOUND_CONF), timeout=30.0)
	if code != 0:
		return False, f"Config check failed: {stderr}"

	# Preflight the listen sockets so a busy port reports a precise reason
	# instead of unbound dying with a bare exit code.
	conflict = await _preflight_listen_sockets()
	if conflict:
		_log.error("DNS_START listen socket conflict: %s", conflict)
		return False, f"Port conflict: {conflict}"

	# Start unbound in foreground mode
	# NOTE: stderr=DEVNULL to prevent pipe deadlock (Unbound logs continuously
	# and fills the pipe buffer if not drained; it already logs to its own file)
	try:
		_unbound_proc = await asyncio.create_subprocess_exec(
			_unbound_bin,
			"-d",
			"-c",
			str(UNBOUND_CONF),
			stdout=asyncio.subprocess.DEVNULL,
			stderr=asyncio.subprocess.DEVNULL,
			start_new_session=True,
		)

		started_at = time.monotonic()
		deadline = started_at + _START_TIMEOUT
		stable_after = started_at + _START_STABLE_SECONDS
		while time.monotonic() < deadline:
			# Fast-check managed process directly (avoid pgrep spam during startup)
			if _unbound_proc is not None and time.monotonic() >= stable_after and _pid_is_running(_unbound_proc.pid):
				_running_state.update(True)
				_log.info("DNS_START unbound started")
				# Configure /etc/resolv.conf so container can use local DNS
				# (run in thread to avoid blocking event loop on slow filesystems)
				if _should_manage_resolv_conf():
					await asyncio.to_thread(_configure_resolv_conf)
				# Start supervisor task to reap process on unexpected exit
				_ensure_supervisor_task()
				return True, "Unbound started"
			if _unbound_proc is not None and _unbound_proc.returncode is not None:
				# Process exited during startup
				msg = f"Failed to start (exit code {_unbound_proc.returncode})"
				_log.error("DNS_START %s", msg)
				# Clean up dead process handle
				await _reap_managed_proc()
				return False, msg
			await asyncio.sleep(_START_POLL_INTERVAL)

		# Timeout: kill process before reaping to prevent deadlock
		if _unbound_proc is not None and _unbound_proc.returncode is None:
			await _kill_pid(_unbound_proc.pid)
		await _reap_managed_proc()
		return False, "Unbound failed to start (timeout)"
	except asyncio.CancelledError:
		# CancelledError is a BaseException, not caught below. If this task is
		# cancelled (e.g. shutdown, or a scheduler timeout) after the subprocess
		# was spawned but before _ensure_supervisor_task() ran, nothing would
		# ever reap it — an unsupervised unbound process would keep running.
		proc = _unbound_proc
		if proc is not None and proc.returncode is None:
			try:
				proc.kill()
				await asyncio.shield(proc.wait())
			except Exception:
				_log.warning("DNS_START failed to kill unbound after cancellation", exc_info=True)
		_unbound_proc = None
		invalidate_running_cache()
		raise
	except Exception as e:
		_log.exception("DNS_START unexpected error")
		return False, f"Failed to start: {e}"


def _restore_resolv_conf() -> None:
	"""Restore /etc/resolv.conf from backup created during start."""
	if not _should_manage_resolv_conf():
		return

	backup_path = _RESOLV_CONF.with_suffix(".conf.backup")
	if not backup_path.exists():
		return
	try:
		current = _RESOLV_CONF.read_text(encoding="utf-8", errors="replace")
		if _RESOLV_MANAGED_MARKER not in current:
			_log.debug("DNS_STOP resolv.conf no longer managed by WireBuddy, skipping restore")
			return

		backup_content = backup_path.read_text(encoding="utf-8")
		atomic_write_text(_RESOLV_CONF, backup_content)
		backup_path.unlink()
		_log.info("DNS_STOP restored /etc/resolv.conf from backup")
	except OSError as exc:
		# EBUSY is expected in Docker host networking when resolv.conf is a mount
		if exc.errno == errno.EBUSY:
			_log.debug("DNS_STOP /etc/resolv.conf is mounted (host networking), skipping restore")
		else:
			_log.debug("DNS_STOP failed to restore resolv.conf: %s", exc)
	except Exception as exc:
		_log.debug("DNS_STOP failed to restore resolv.conf: %s", exc)


async def _stop_impl() -> tuple[bool, str]:
	"""Stop unbound (internal implementation without lock)."""
	invalidate_running_cache()

	# 1. Try managed process handle first
	if _unbound_proc is not None and _unbound_proc.returncode is None and await _kill_pid(_unbound_proc.pid):
		await _reap_managed_proc()
		_remove_stale_pid_file()
		_restore_resolv_conf()
		_log.info("DNS_STOP unbound stopped (managed proc)")
		return True, "Unbound stopped"

	# 2. Try PID file
	pid = _read_unbound_pid()
	if pid and _pid_is_running(pid) and await _kill_pid(pid):
		_remove_stale_pid_file()
		await _reap_managed_proc()
		_restore_resolv_conf()
		_log.info("DNS_STOP unbound stopped (pid file)")
		return True, "Unbound stopped"

	# 3. Fallback: pgrep to find PID, then targeted kill
	pids = await _find_wirebuddy_unbound_pids()
	if pids:
		killed_all = True
		for pid in pids:
			if not await _kill_pid(pid):
				killed_all = False
		if not killed_all:
			_log.warning("DNS_STOP some unbound processes could not be killed")
		_remove_stale_pid_file()
		await _reap_managed_proc()
		invalidate_running_cache()
		if not await is_running():
			_restore_resolv_conf()
			_log.info("DNS_STOP unbound stopped (pgrep fallback)")
			return True, "Unbound stopped"

	invalidate_running_cache()
	if not await is_running():
		_restore_resolv_conf()
		return True, "Unbound is not running"

	return False, "Failed to stop unbound"


async def _reload_impl() -> tuple[bool, str]:
	"""Reload unbound config (internal implementation without lock).

	Pre-validates config with unbound-checkconf before sending SIGHUP.
	If validation fails, returns error without reloading (prevents crash).
	"""
	# First validate config to prevent crash on reload. Same trusted absolute path
	# as the start path; never fall back to a bare name resolved through PATH.
	if not is_unbound_installed() or _unbound_checkconf_bin is None:
		return False, "unbound-checkconf not found at a trusted path"
	code, _, stderr = await run_exec(_unbound_checkconf_bin, str(UNBOUND_CONF), timeout=30.0)
	if code != 0:
		error_msg = stderr.strip().split("\n")[-1] if stderr.strip() else "unknown error"
		_log.error("DNS_RELOAD config validation failed: %s", error_msg)
		return False, f"Config validation failed: {error_msg[:200]}"

	# Check PID file first, then fall back to managed process handle
	pid = _read_unbound_pid()
	if pid is None and _unbound_proc is not None and _unbound_proc.returncode is None:
		pid = _unbound_proc.pid

	if pid and _pid_uses_wirebuddy_config(pid):
		try:
			os.kill(pid, signal.SIGHUP)
			# Give unbound a moment to process the reload before declaring success
			await asyncio.sleep(0.5)
			# Verify it's still running after the reload
			if _pid_is_running(pid):
				_log.info("DNS_RELOAD config reloaded (pid=%d)", pid)
				return True, "Configuration reloaded"
			invalidate_running_cache()
			_log.error("DNS_RELOAD unbound crashed during reload (pid=%d)", pid)
			return False, "Unbound crashed during reload - will be auto-restarted by watchdog"
		except ProcessLookupError:
			invalidate_running_cache()
			return False, "Reload failed: unbound is not running"
		except Exception as e:
			invalidate_running_cache()
			return False, f"Reload failed: {e}"

	invalidate_running_cache()
	pids = await _find_wirebuddy_unbound_pids()
	if pids:
		reloaded = False
		for fallback_pid in pids:
			try:
				os.kill(fallback_pid, signal.SIGHUP)
				reloaded = True
			except ProcessLookupError:
				continue
			except Exception as exc:
				_log.debug("DNS_RELOAD failed to signal pid=%d: %s", fallback_pid, exc)

		if not reloaded:
			return False, "Reload failed: no WireBuddy unbound process found"

		await asyncio.sleep(0.5)
		invalidate_running_cache()
		if await is_running():
			_log.info("DNS_RELOAD config reloaded (pgrep fallback)")
			return True, "Configuration reloaded"
		_log.error("DNS_RELOAD unbound not running after pgrep fallback reload")
		return False, "Reload failed: unbound stopped after SIGHUP"
	return False, "Reload failed: unbound not running"


# ---------------------------------------------------------------------------
# Public API (with concurrency protection)
# ---------------------------------------------------------------------------


async def start() -> tuple[bool, str]:
	"""Start unbound."""
	async with _proc_lock:
		result = await _start_impl()
		if result[0]:
			# Reset watchdog failures on successful start
			_reset_watchdog_failures()
		return result


async def stop() -> tuple[bool, str]:
	"""Stop unbound."""
	async with _proc_lock:
		return await _stop_impl()


async def restart() -> tuple[bool, str]:
	"""Restart unbound."""
	global _intentional_stop
	async with _proc_lock:
		_intentional_stop = True  # Signal supervisor not to warn
		result: tuple[bool, str] = (False, "Restart aborted")
		try:
			stop_ok, stop_msg = await _stop_impl()
			if not stop_ok:
				return False, f"Restart aborted: {stop_msg}"
			result = await _start_impl()
		finally:
			_intentional_stop = False  # Always reset even on exceptions
		if result[0]:
			_reset_watchdog_failures()
		return result


async def reload_config() -> tuple[bool, str]:
	"""Send SIGHUP to unbound to reload configuration."""
	async with _proc_lock:
		return await _reload_impl()


# ---------------------------------------------------------------------------
# Watchdog
# ---------------------------------------------------------------------------

# Consecutive restart failures before giving up (reset on success)
_MAX_WATCHDOG_FAILURES = 5
_watchdog_failures = 0


async def watchdog(should_be_running_func: Callable[[], bool | Awaitable[bool]]) -> None:
	"""Health check: restart unbound if it crashed unexpectedly.

	Args:
		should_be_running_func: Callable that returns True if DNS service
			is enabled (i.e., unbound should be running).
			Can be synchronous or return an awaitable (coroutine).

	This is designed to be called periodically by the scheduler.
	It will only attempt restart if:
	1. Unbound binaries are installed
	2. DNS service is enabled (user hasn't manually disabled it)
	3. Unbound is not currently running
	4. We haven't exceeded max consecutive failures
	"""
	global _watchdog_failures

	# Skip if unbound is not installed
	if not is_unbound_installed():
		return

	result = should_be_running_func()
	# Handle both sync and async callables. isawaitable (not iscoroutine) so
	# Futures/Tasks/custom awaitables match the declared Awaitable[bool]
	# contract too, not just plain coroutine objects.
	if inspect.isawaitable(result):
		should_run = await result
	else:
		should_run = result

	if not should_run:
		# User disabled DNS, don't auto-restart
		async with _proc_lock:
			_watchdog_failures = 0  # Reset failure counter
		return

	# Read failure count under lock, then release before sleeping
	async with _proc_lock:
		if await is_running():
			_watchdog_failures = 0  # Reset on success
			return
		if _watchdog_failures >= _MAX_WATCHDOG_FAILURES:
			# Too many failures, stop trying (prevent log spam)
			# Will reset if manually started or DNS toggled
			return
		current_failures = _watchdog_failures

	# Exponential backoff WITHOUT holding the lock
	if current_failures > 0:
		backoff = min(2**current_failures, 60)
		_log.info("DNS_WATCHDOG backing off %ds before retry", backoff)
		await asyncio.sleep(backoff)

	# Re-acquire and re-check (state may have changed during sleep)
	async with _proc_lock:
		if await is_running():
			_watchdog_failures = 0  # Reset on success
			return
		if _watchdog_failures >= _MAX_WATCHDOG_FAILURES:
			return

		_log.warning(
			"DNS_WATCHDOG unbound not running, attempting restart (attempt %d/%d)",
			_watchdog_failures + 1,
			_MAX_WATCHDOG_FAILURES,
		)

		ok, msg = await _start_impl()
		if ok:
			_log.info("DNS_WATCHDOG unbound restarted successfully")
			_watchdog_failures = 0
		else:
			_watchdog_failures += 1
			_log.error(
				"DNS_WATCHDOG restart failed (%d/%d): %s",
				_watchdog_failures,
				_MAX_WATCHDOG_FAILURES,
				msg,
			)
			if _watchdog_failures >= _MAX_WATCHDOG_FAILURES:
				_log.critical("DNS_WATCHDOG max restart attempts reached, giving up. Manual intervention required.")


def _reset_watchdog_failures() -> None:
	"""Reset the watchdog failure counter (internal, no lock).

	IMPORTANT: Caller must hold _proc_lock or ensure no concurrent access.
	"""
	global _watchdog_failures
	_watchdog_failures = 0


__all__ = [
	"invalidate_running_cache",
	"is_running",
	"is_unbound_installed",
	"reload_config",
	"restart",
	"start",
	"stop",
	"watchdog",
]
