#!/usr/bin/env python3
#
# app/node/daemon.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Node daemon — WireGuard runtime that syncs with a master.

Reads WIREBUDDY_ENROLLMENT_TOKEN from environment, enrolls with the
master if not yet enrolled, then enters a sync loop polling for
configuration changes and pushing heartbeats.

Maintains a local SQLite-backed metrics queue for reliable delivery,
listens for master SSE events, and runs scheduled and on-demand speedtests.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import random
import re
import signal
import sqlite3
import ssl
import stat
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime as dt
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx2
from gillbates_shutdown_handler import install_loop_handlers

from ..utils.async_utils import cancel_tasks as _cancel_tasks
from ..utils.async_utils import interruptible_sleep as _interruptible_sleep
from ..utils.banner import print_banner_once
from ..utils.config import parse_strict_bool
from ..utils.enrollment_signing import (
	decode_token_v2,
	is_public_key_string,
	is_token_v2,
	parse_public_key,
)
from ..utils.fs import fsync_dir
from ..utils.logging_setup import setup_logging
from ..utils.node_token import (
	get_cert_fingerprint,
	verify_enrollment_token,
	verify_enrollment_token_v2,
)
from ..utils.speedtest_window import (
	seconds_until_next_day_window as _seconds_until_next_day_window,
)
from ..utils.speedtest_window import (
	seconds_until_night_window as _seconds_until_night_window,
)
from ..utils.version import get_version
from .cert import clear_node_cert, ensure_node_cert
from .metrics_queue import (
	ack_up_to_seq,
	close_queue,
	enqueue_peer_traffic,
	get_pending_batch,
	get_queue_stats,
	init_queue,
	serialize_batch_for_api,
)
from .wg_manager import apply_config, get_wg_dump, shutdown_all_interfaces

_log = logging.getLogger(__name__)


def _env_int(name: str, default: int, minimum: int) -> int:
	raw = os.environ.get(name)
	if raw is None:
		return default
	try:
		return max(minimum, int(raw))
	except ValueError:
		raise ValueError(f"Environment variable {name} must be an integer, got: {raw!r}") from None


try:
	SYNC_INTERVAL = _env_int("WIREBUDDY_NODE_SYNC_INTERVAL", 30, 5)
	SYNC_INTERVAL_FAST = _env_int("WIREBUDDY_NODE_SYNC_INTERVAL_FAST", 5, 1)
	ENROLLMENT_RETRY_ATTEMPTS = _env_int("WIREBUDDY_ENROLLMENT_RETRY_ATTEMPTS", 3, 1)
except ValueError as _env_err:
	raise SystemExit(f"Configuration error: {_env_err}") from None
SESSION_PROPAGATION_DELAY = 0.5  # Delay after enrollment to ensure master has committed session secret

_SPEEDTEST_RUN_TIMEOUT_SECONDS = 120
_SPEEDTEST_RETRY_DELAY_SECONDS = 300
_SPEEDTEST_LAST_RUN_FILE = "speedtest_last_run"
DATA_DIR = Path("/app/data")
STATE_FILE = DATA_DIR / "node_state.json"

# Failure detection thresholds
_MAX_AUTH_FAILURES = 3  # Consecutive 401 errors before assuming node removal
_MAX_PENDING_SPEEDTEST_COMMANDS = 1  # Only one on-demand test may be queued at a time
_MAX_PENDING_CONFIG_COMMANDS = 256  # Cap unacked config_changed command ids awaiting ACK
_MAX_RECONNECT_DELAY = 60  # Maximum SSE reconnection delay in seconds
_MAX_DECODED_ENROLLMENT_TOKEN_SIZE = 65_536
_MAX_SSE_EVENT_SIZE = 64 * 1024
_SSE_LINE_END_RE = re.compile(rb"[\r\n]")
_MAX_CONFIG_SIZE = 5 * 1024 * 1024


def _validate_master_url(raw_url: str) -> str:
	"""Validate the master URL and forbid insecure HTTP by default."""
	master_url = raw_url.strip().rstrip("/")
	parsed = urlparse(master_url)
	if parsed.scheme != "https":
		allow_insecure_http = os.getenv("WIREBUDDY_ALLOW_INSECURE_MASTER_HTTP") == "1"
		if parsed.scheme == "http" and allow_insecure_http:
			_log.warning("Using insecure HTTP master URL because dev override is enabled")
		else:
			raise RuntimeError("master_url must use https://")
	if not parsed.hostname:
		raise RuntimeError("master_url must include a hostname")
	if parsed.username or parsed.password:
		raise RuntimeError("master_url must not contain embedded credentials")
	if parsed.query or parsed.fragment:
		raise RuntimeError("master_url must not contain query parameters or fragments")
	return master_url


def _build_request_headers(api_secret: str, cert_fingerprint: str) -> dict[str, str]:
	"""Build per-request authentication headers."""
	return {
		"Authorization": f"Bearer {api_secret}",
		"X-Client-Cert-Fingerprint": cert_fingerprint,
	}


def _extract_error_detail(response: httpx2.Response) -> str:
	"""Extract error detail from HTTP response for logging.

	Safely handles both complete and streaming responses.
	"""
	with contextlib.suppress(Exception):
		data = response.json()
		if isinstance(data, dict):
			return str(data.get("detail", ""))[:200]

	try:
		body = response.content[:200].decode("utf-8", errors="replace")
		return body.replace("\n", "\\n").replace("\r", "\\r")
	except Exception:
		return ""


def _decode_enrollment_token_payload(token_string: str) -> dict[str, Any]:
	"""Decode a v1 or v2 token payload without verifying its signature."""
	if len(token_string) > 16384:
		raise ValueError("Enrollment token too large")

	try:
		if is_token_v2(token_string):
			payload_bytes, _signature = decode_token_v2(token_string)
			payload = json.loads(payload_bytes.decode("utf-8"))
		else:
			decoded = base64.urlsafe_b64decode(token_string.encode("ascii"))
			if len(decoded) > _MAX_DECODED_ENROLLMENT_TOKEN_SIZE:
				raise ValueError("Decoded enrollment token too large")
			raw = decoded.decode("utf-8")
			payload_json, _signature = raw.rsplit(".", 1)
			payload = json.loads(payload_json)
	except Exception as exc:
		raise ValueError("Failed to decode enrollment token") from exc

	if not isinstance(payload, dict):
		raise ValueError("Enrollment token payload must be a JSON object")

	for field in ("master_url", "node_id", "api_secret"):
		value = payload.get(field)
		if not isinstance(value, str) or not value.strip():
			raise ValueError(f"Invalid enrollment token field: {field}")
	return payload


def _parse_enrollment_token(token_string: str, verify_key: str | None = None) -> dict[str, Any]:
	"""Parse the enrollment token and require local signature verification by default.

	A v2 token needs a pinned ``wbpk2:`` public key. A legacy v1 token needs the
	legacy HMAC secret and is refused outright when a v2 key is pinned (no
	downgrade) or ``WIREBUDDY_ENROLLMENT_ALLOW_V1`` is off.
	"""
	verify_key = (verify_key or "").strip()
	pinned_v2 = is_public_key_string(verify_key)

	if is_token_v2(token_string):
		if pinned_v2:
			return verify_enrollment_token_v2(token_string, parse_public_key(verify_key))
		if verify_key:
			raise ValueError("A v2 enrollment token requires a wbpk2: public verification key")
	else:
		if pinned_v2:
			raise ValueError("Legacy v1 enrollment token refused: a v2 verification key is pinned")
		if verify_key:
			if not parse_strict_bool("WIREBUDDY_ENROLLMENT_ALLOW_V1", True):
				raise ValueError("Legacy v1 enrollment tokens are disabled (WIREBUDDY_ENROLLMENT_ALLOW_V1=0)")
			_log.warning("Deprecated v1 enrollment token verified with the master secret; use a v2 token and pin the wbpk2: key")
			return verify_enrollment_token(token_string, verify_key)

	if os.getenv("WIREBUDDY_ALLOW_UNVERIFIED_ENROLLMENT_TOKEN") == "1":
		_log.warning("Enrollment token verification disabled by explicit dev override")
		return _decode_enrollment_token_payload(token_string)

	raise ValueError("WIREBUDDY_ENROLLMENT_VERIFY_KEY is required")


def _load_state() -> dict[str, Any] | None:
	"""Load persisted node runtime state."""
	o_nofollow = getattr(os, "O_NOFOLLOW", 0)
	try:
		fd = os.open(STATE_FILE, os.O_RDONLY | o_nofollow)
	except FileNotFoundError:
		return None
	except OSError as exc:
		raise RuntimeError(f"Refusing to load node state: {exc}") from exc

	try:
		state_stat = os.fstat(fd)
		if stat.S_ISLNK(state_stat.st_mode):
			raise RuntimeError("Refusing to load node state from symlink")
		if not stat.S_ISREG(state_stat.st_mode):
			raise RuntimeError("Node state path is not a regular file")
		if state_stat.st_mode & 0o077:
			raise RuntimeError("Insecure permissions on node state file")
		if hasattr(os, "getuid") and state_stat.st_uid != os.getuid():
			raise RuntimeError("Node state file is not owned by the current user")
		try:
			with os.fdopen(fd, "r", encoding="utf-8") as handle:
				fd = -1
				state = json.load(handle)
		except (OSError, json.JSONDecodeError) as exc:
			raise RuntimeError(f"Failed to load node state from {STATE_FILE}: {exc}") from exc
	finally:
		if fd != -1:
			os.close(fd)

	if not isinstance(state, dict):
		raise RuntimeError("Persisted node state must be a JSON object")

	required_fields = ("master_url", "node_id", "api_secret")
	for field in required_fields:
		value = state.get(field)
		if not isinstance(value, str) or not value.strip():
			raise RuntimeError(f"Persisted node state is missing a valid '{field}'")

	config_version = state.get("config_version")
	if config_version is not None and not isinstance(config_version, str):
		raise RuntimeError("Persisted node state has an invalid 'config_version'")

	return state


def _save_state(state: dict[str, Any]) -> None:
	"""Persist node runtime state with restrictive permissions."""
	DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
	DATA_DIR.chmod(0o700)
	fd, tmp_name = tempfile.mkstemp(
		dir=str(DATA_DIR),
		prefix="node_state.",
		suffix=".tmp",
	)
	tmp = Path(tmp_name)
	try:
		os.fchmod(fd, 0o600)
		with os.fdopen(fd, "w", encoding="utf-8") as handle:
			json.dump(state, handle, separators=(",", ":"), sort_keys=True)
			handle.flush()
			os.fsync(handle.fileno())
		tmp.replace(STATE_FILE)
		fsync_dir(DATA_DIR)
	except Exception:
		try:
			tmp.unlink(missing_ok=True)
		except OSError as cleanup_exc:
			_log.warning("Failed to clean up temporary state file %s: %s", tmp, cleanup_exc)
		raise


def _clear_enrollment_state() -> None:
	"""Clear all enrollment state for re-enrollment with a new token.

	Removes node state, certificates, and metrics queue.
	"""
	if STATE_FILE.exists():
		if STATE_FILE.is_symlink():
			raise RuntimeError(f"Refusing to delete symlink: {STATE_FILE}")
		STATE_FILE.unlink()
		_log.info("Removed old node state file")

	clear_node_cert(DATA_DIR)

	# Clear metrics queue — old metrics are for a different master/context
	queue_file = DATA_DIR / "metrics_queue.db"
	cleared = False
	for suffix in ("", "-wal", "-shm"):
		f = queue_file.parent / (queue_file.name + suffix)
		if f.exists():
			if f.is_symlink():
				raise RuntimeError(f"Refusing to delete symlink: {f}")
			f.unlink()
			cleared = True
	if cleared:
		_log.info("Cleared old metrics queue")


def _resolve_tls_verify(state: dict[str, Any] | None) -> tuple[ssl.SSLContext, str | None]:
	"""Resolve TLS verification settings for master API calls.

	Returns an SSLContext with TLS 1.2 minimum enforced to prevent
	downgrade attacks. If a custom CA file is configured, it will be
	loaded into the context.
	"""
	ca_file_raw = os.getenv("WIREBUDDY_MASTER_CA_FILE") or (state.get("master_ca_file") if state is not None else None)

	return _create_ssl_context(ca_file_raw)


def _create_ssl_context(ca_file: str | None = None) -> tuple[ssl.SSLContext, str | None]:
	"""Create a fresh SSLContext with TLS 1.2 minimum.

	Creates a new context instance to avoid sharing contexts between
	httpx2 clients (contexts may have internal state).
	"""
	# Create SSL context with TLS 1.2 minimum (prevents downgrade attacks)
	ssl_ctx = ssl.create_default_context()
	ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
	try:
		ssl_ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
	except ssl.SSLError as exc:
		_log.warning("Could not apply hardened TLS cipher policy: %s", exc)
	if hasattr(ssl_ctx, "set_ciphersuites"):
		try:
			ssl_ctx.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")
		except ssl.SSLError as exc:
			_log.warning("Could not apply TLS 1.3 cipher suite policy: %s", exc)

	if not ca_file:
		# Use system CA certificates with TLS 1.2+ enforced
		return ssl_ctx, None

	ca_path = Path(str(ca_file)).expanduser()
	if not ca_path.exists() or not ca_path.is_file():
		raise RuntimeError(f"Configured master CA file does not exist: {ca_path}")

	# Load custom CA certificate
	ssl_ctx.load_verify_locations(cafile=str(ca_path))
	return ssl_ctx, str(ca_path)


def _read_last_speedtest_run() -> dt.date | None:
	"""Read the UTC calendar day of the last speedtest run.

	Files written by older versions hold the *local* calendar day. Such a day is
	accepted as "ran today" for the UTC day it overlaps as well, so the switch to
	UTC does not trigger a second run (see ``_ran_speedtest_today``).
	"""
	path = DATA_DIR / _SPEEDTEST_LAST_RUN_FILE
	if not path.exists():
		return None
	try:
		raw = path.read_text(encoding="utf-8").strip()
		if not raw:
			return None
		try:
			return dt.fromisoformat(raw).date()
		except ValueError:
			return dt.fromtimestamp(float(raw), UTC).date()
	except ValueError, OSError:
		return None


def _ran_speedtest_today(last_run_date: dt.date | None, today: dt.date) -> bool:
	"""Return True when the last run counts for the UTC day ``today``.

	The state file is written right after a run, so its modification time (UTC
	day) also covers a file from an older version that stored the local day.
	"""
	if last_run_date == today:
		return True
	try:
		mtime = (DATA_DIR / _SPEEDTEST_LAST_RUN_FILE).stat().st_mtime
	except OSError:
		return False
	return dt.fromtimestamp(mtime, UTC).date() == today


def _write_last_speedtest_run(ts: float) -> None:
	"""Write the timestamp of the last speedtest run."""
	path = DATA_DIR / _SPEEDTEST_LAST_RUN_FILE
	fd, tmp_name = tempfile.mkstemp(dir=str(DATA_DIR), prefix=f".{path.name}.", suffix=".tmp")
	tmp_path = Path(tmp_name)
	try:
		os.fchmod(fd, 0o600)
		with os.fdopen(fd, "w", encoding="utf-8") as handle:
			fd = -1
			handle.write(dt.fromtimestamp(ts, UTC).date().isoformat())
			handle.flush()
			os.fsync(handle.fileno())
		tmp_path.replace(path)
		fsync_dir(DATA_DIR)
	except OSError as exc:
		_log.warning("Failed to write speedtest last run timestamp: %s", exc)
	finally:
		if fd != -1:
			os.close(fd)
		tmp_path.unlink(missing_ok=True)


async def _send_speedtest_progress(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	event: dict,
) -> None:
	"""Send speedtest progress update to master (best-effort, no retry)."""
	try:
		await client.post(
			f"{master_url}/api/nodes/speedtest/progress",
			headers=_build_request_headers(api_secret, cert_fingerprint),
			json={
				"phase": event.get("phase", ""),
				"progress": event.get("progress", 0),
				"message": event.get("message", ""),
				"detail": event.get("detail"),
			},
			timeout=5.0,  # Short timeout for progress updates
		)
	except Exception as exc:
		_log.debug("Speedtest progress push failed: %s", exc, exc_info=True)


async def _ack_node_command(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	command_id: int,
) -> bool:
	"""Acknowledge a durable master command after the node handled it."""
	if command_id <= 0:
		return False
	try:
		resp = await client.post(
			f"{master_url}/api/nodes/commands/{command_id}/ack",
			headers=_build_request_headers(api_secret, cert_fingerprint),
			timeout=5.0,
		)
		resp.raise_for_status()
		return True
	except Exception as exc:
		_log.warning("Failed to acknowledge node command %s: %s", command_id, exc)
		return False


def _extract_command_id(data: str) -> int | None:
	"""Extract a durable command_id from an SSE data payload."""
	if not data:
		return None
	try:
		parsed = json.loads(data)
	except Exception:
		return None
	if not isinstance(parsed, dict):
		return None
	try:
		command_id = int(parsed.get("command_id") or 0)
	except TypeError, ValueError:
		return None
	return command_id if command_id > 0 else None


async def _run_node_speedtest(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
) -> bool:
	"""Run a speedtest and submit results to master.

	Sends progress updates to master during the test for real-time UI feedback.

	Returns True if successful, False otherwise.
	"""
	from gillbates_speedtest import SpeedtestBusyError, acquire_speedtest_run_lease_async, run_speedtest

	_log.info("NODE_SPEEDTEST starting bandwidth measurement")

	try:
		lease = await acquire_speedtest_run_lease_async(DATA_DIR, cooldown_seconds=0)
	except SpeedtestBusyError:
		_log.info("NODE_SPEEDTEST skipped: another test already running")
		return False

	# Progress callback to send updates to master
	progress_task: asyncio.Task[None] | None = None
	latest_event: dict[str, Any] | None = None

	async def progress_callback(event: dict) -> None:
		"""Send latest progress update to master with bounded in-flight work."""
		nonlocal progress_task, latest_event
		latest_event = dict(event)
		if progress_task is not None and not progress_task.done():
			return

		async def _drain_progress_updates() -> None:
			nonlocal latest_event
			while latest_event is not None:
				event_to_send = latest_event
				latest_event = None
				await _send_speedtest_progress(
					client,
					master_url,
					api_secret,
					cert_fingerprint,
					event_to_send,
				)

		try:
			progress_task = asyncio.create_task(_drain_progress_updates())

			def _consume_progress_exception(done_task: asyncio.Task[None]) -> None:
				nonlocal progress_task
				if done_task.cancelled():
					progress_task = None
					return
				exc = done_task.exception()
				progress_task = None
				if exc is not None:
					_log.debug("Speedtest progress push failed: %s", exc, exc_info=True)

			progress_task.add_done_callback(_consume_progress_exception)
		except Exception:
			_log.debug("Speedtest progress callback scheduling failed", exc_info=True)

	try:
		async with lease:
			# No country_resolver: a node loads no GeoIP data, so the lookup would only cost
			# DNS time. The package falls back to the ccTLD; a missing code is optional.
			result = await asyncio.wait_for(run_speedtest(progress_callback=progress_callback), timeout=_SPEEDTEST_RUN_TIMEOUT_SECONDS)
			if result.get("status") == "ok":
				lease.mark_success()
	except TimeoutError:
		_log.error("NODE_SPEEDTEST timeout after %ds", _SPEEDTEST_RUN_TIMEOUT_SECONDS)
		result = {"status": "error", "reason": f"Timeout after {_SPEEDTEST_RUN_TIMEOUT_SECONDS}s"}
	except Exception as exc:
		_log.error("NODE_SPEEDTEST failed: %s", exc)
		result = {"status": "error", "reason": str(exc)}
	finally:
		if progress_task is not None and not progress_task.done():
			progress_task.cancel()
			with contextlib.suppress(asyncio.CancelledError):
				await progress_task

	# Submit result to master
	try:
		resp = await client.post(
			f"{master_url}/api/nodes/speedtest",
			headers=_build_request_headers(api_secret, cert_fingerprint),
			json=result,
		)
		resp.raise_for_status()
		_log.info(
			"NODE_SPEEDTEST submitted to master: status=%s dl=%.2f ul=%.2f",
			result.get("status"),
			result.get("download_mbit", 0),
			result.get("upload_mbit", 0),
		)
		return True
	except httpx2.HTTPError as exc:
		_log.warning("NODE_SPEEDTEST failed to submit to master: %s", exc)
		return False


async def _speedtest_scheduler(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	shutdown_event: asyncio.Event,
) -> None:
	"""Background task that runs daily speedtests during the night window.

	Runs once per day, during 02:00-04:00 UTC with jitter to avoid
	all nodes running simultaneously.
	"""
	while not shutdown_event.is_set():
		try:
			# Check if we already ran a test today
			last_run_date = await asyncio.to_thread(_read_last_speedtest_run)
			today = dt.now(UTC).date()

			if await asyncio.to_thread(_ran_speedtest_today, last_run_date, today):
				# Already ran today. seconds_until_night_window() returns 0.0 for
				# the whole night window, so without skipping here the loop would
				# re-run speedtests back-to-back until the window closes. Sleep
				# until the next day's window instead.
				wait_seconds = _seconds_until_next_day_window()
				_log.debug(
					"NODE_SPEEDTEST already ran today (%s), next window in %.0fs",
					today.isoformat(),
					wait_seconds,
				)
				if await _interruptible_sleep(wait_seconds, shutdown_event):
					return
				continue

			wait_seconds = _seconds_until_night_window()
			_log.info(
				"NODE_SPEEDTEST scheduled in %.0f seconds (last run: %s)",
				wait_seconds,
				last_run_date.isoformat() if last_run_date else "never",
			)

			# Wait for the night window, checking for shutdown periodically
			if await _interruptible_sleep(wait_seconds, shutdown_event):
				return

			if shutdown_event.is_set():
				return

			success = await _run_node_speedtest(client, master_url, api_secret, cert_fingerprint)
			if success:
				await asyncio.to_thread(_write_last_speedtest_run, time.time())
			# Inside the night window the wait above is 0, so a failed run would retry at once.
			elif await _interruptible_sleep(_SPEEDTEST_RETRY_DELAY_SECONDS, shutdown_event):
				return

		except asyncio.CancelledError:
			raise
		except Exception:
			_log.exception("NODE_SPEEDTEST scheduler error")
			if await _interruptible_sleep(_SPEEDTEST_RETRY_DELAY_SECONDS, shutdown_event):
				return


async def _ack_pending_command_ids(
	command_ids: deque[int],
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
) -> None:
	"""Acknowledge queued durable commands in order until one ACK fails."""
	while command_ids:
		command_id = command_ids[0]
		if not await _ack_node_command(client, master_url, api_secret, cert_fingerprint, command_id):
			return
		command_ids.popleft()


async def _speedtest_on_demand_handler(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	speedtest_requested_event: asyncio.Event,
	speedtest_requested_command_ids: deque[int | None],
	shutdown_event: asyncio.Event,
) -> None:
	"""Background task that runs speedtests when requested via SSE.

	Waits for speedtest_requested_event to be set, then runs queued speedtests.
	"""
	while not shutdown_event.is_set():
		try:
			# Wait for a speedtest request or shutdown
			_tasks = {
				asyncio.create_task(speedtest_requested_event.wait()),
				asyncio.create_task(shutdown_event.wait()),
			}
			_done, _pending = await asyncio.wait(_tasks, return_when=asyncio.FIRST_COMPLETED)
			for _t in _pending:
				_t.cancel()
				with contextlib.suppress(asyncio.CancelledError):
					await _t

			if shutdown_event.is_set():
				return

			if speedtest_requested_event.is_set():
				command_id = speedtest_requested_command_ids.popleft() if speedtest_requested_command_ids else None
				if not speedtest_requested_command_ids:
					speedtest_requested_event.clear()
				_log.info("NODE_SPEEDTEST on-demand request received from master")
				success = await _run_node_speedtest(client, master_url, api_secret, cert_fingerprint)
				if command_id is not None:
					if success:
						acked = await _ack_node_command(client, master_url, api_secret, cert_fingerprint, command_id)
						if not acked:
							_log.warning("Failed to ACK processed speedtest command_id=%s", command_id)
					else:
						_log.warning(
							"Leaving speedtest command_id=%s unacked: no result was submitted",
							command_id,
						)
		except asyncio.CancelledError:
			return
		except Exception:
			_log.exception("NODE_SPEEDTEST on-demand handler error")
			await asyncio.sleep(5)  # Brief delay before continuing


@dataclass(frozen=True, slots=True)
class EnrollResult:
	success: bool
	config: dict[str, Any] | None
	config_version: str | None
	session_secret: str | None
	fatal: bool = False  # Permanent error — do not retry


async def _read_limited_response(response: httpx2.Response, limit: int) -> bytes:
	"""Read a streamed HTTP response while enforcing a hard byte limit."""
	content_length = response.headers.get("content-length")
	if content_length is not None:
		try:
			if int(content_length) > limit:
				raise RuntimeError("Config payload too large")
		except ValueError:
			pass

	chunks: list[bytes] = []
	total = 0
	async for chunk in response.aiter_bytes():
		total += len(chunk)
		if total > limit:
			raise RuntimeError("Config payload too large")
		chunks.append(chunk)
	return b"".join(chunks)


async def main() -> None:
	"""Primary async entry point for the node daemon."""
	print_banner_once()
	setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
	_log.info("WireBuddy Node Daemon starting...")

	def _prepare_data_dir() -> None:
		DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
		# mkdir's mode is subject to umask, so re-assert 0o700 on a directory
		# that may already exist with looser permissions.
		DATA_DIR.chmod(0o700)

	# mkdir and chmod are blocking syscalls, so keep them off the event loop.
	await asyncio.to_thread(_prepare_data_dir)

	try:
		state = _load_state()
	except RuntimeError as exc:
		_log.critical("%s", exc)
		sys.exit(1)

	token_str = os.getenv("WIREBUDDY_ENROLLMENT_TOKEN")
	verify_key = os.getenv("WIREBUDDY_ENROLLMENT_VERIFY_KEY")
	payload: dict[str, Any] | None = None

	if state is None:
		if not token_str:
			_log.critical("WIREBUDDY_ENROLLMENT_TOKEN is required for first bootstrap")
			sys.exit(1)
		try:
			payload = _parse_enrollment_token(token_str, verify_key)
		except ValueError as exc:
			_log.critical("Failed to parse enrollment token: %s", exc)
			sys.exit(1)
	elif token_str:
		# Check if the new token differs from stored state (re-enrollment scenario)
		try:
			payload = _parse_enrollment_token(token_str, verify_key)
			needs_reenroll = False
			reason = ""

			# Compare via enrollment_secret_hash (not api_secret, which was
			# replaced by a session secret after the first enrollment).
			token_secret_hash = hashlib.sha256(payload["api_secret"].encode("utf-8")).hexdigest()
			stored_hash = state.get("enrollment_secret_hash")

			if payload["node_id"] != state["node_id"]:
				needs_reenroll = True
				reason = f"node_id changed ({payload['node_id']} vs {state['node_id']})"
			elif not stored_hash:
				# Legacy state without enrollment_secret_hash: migrate by adding
				# the hash from the current token. Trust the existing state since
				# it was successfully enrolled with the same token.
				_log.info(
					"Migrating legacy state: adding enrollment_secret_hash (node=%s)",
					state["node_id"],
				)
				state["enrollment_secret_hash"] = token_secret_hash
				await asyncio.to_thread(_save_state, state)
				payload = None  # Using existing state, no re-enrollment needed
			elif token_secret_hash != stored_hash:
				# Token secret changed from last enrollment
				needs_reenroll = True
				reason = "enrollment token was regenerated"

			if needs_reenroll:
				_log.warning("Enrollment token changed: %s — clearing old state for re-enrollment", reason)
				await asyncio.to_thread(_clear_enrollment_state)
				state = None  # Force re-enrollment
			elif payload is not None:
				_log.info("Ignoring WIREBUDDY_ENROLLMENT_TOKEN — already enrolled with this token")
				payload = None  # Not needed, using existing state
		except ValueError as exc:
			# State exists but token verification failed (e.g. missing verify key).
			# Continue with existing state rather than failing - the node was
			# already enrolled successfully and can keep running.
			_log.warning(
				"Cannot verify enrollment token (%s) — continuing with existing enrollment (node=%s)",
				exc,
				state.get("node_id", "unknown"),
			)
			payload = None

	# Use persisted state if available, otherwise use enrollment token payload
	source = state if state is not None else payload
	try:
		master_url = _validate_master_url(str(source["master_url"]))
	except RuntimeError as exc:
		_log.critical("%s", exc)
		sys.exit(1)
	node_id = str(source["node_id"])
	api_secret = str(source["api_secret"])
	node_name = str(source.get("node_name", "unknown"))
	current_config_version = None if state is None else state.get("config_version")

	_log.info("Node: id=%s, name=%s, master=%s", node_id, node_name, master_url)

	# Ensure self-signed certificate
	cert_pem, _key_pem = ensure_node_cert(DATA_DIR, node_id)
	cert_fingerprint = get_cert_fingerprint(cert_pem)

	try:
		tls_verify, master_ca_file = _resolve_tls_verify(state)
	except RuntimeError as exc:
		_log.critical("%s", exc)
		sys.exit(1)

	# Graceful shutdown
	shutdown_event = asyncio.Event()
	loop = asyncio.get_running_loop()

	def _request_shutdown(sig: int) -> None:
		_log.info("Received signal %s, shutting down...", signal.Signals(sig).name)
		shutdown_event.set()

	install_loop_handlers(loop, _request_shutdown)
	node_state: dict[str, Any] = {
		"api_secret": api_secret,
		"config_version": current_config_version,
		"master_ca_file": master_ca_file,
		"master_url": master_url,
		"node_id": node_id,
		"node_name": node_name,
	}
	if state is not None and isinstance(state.get("enrollment_secret_hash"), str):
		node_state["enrollment_secret_hash"] = state["enrollment_secret_hash"]

	# Initialize metrics queue for reliable delivery
	metrics_queue_conn = init_queue(DATA_DIR)
	queue_stats = get_queue_stats(metrics_queue_conn)
	if queue_stats["pending"] > 0:
		_log.info(
			"Metrics queue: %d pending metrics (seq %s-%s, oldest: %s)",
			queue_stats["pending"],
			queue_stats["min_seq"],
			queue_stats["max_seq"],
			queue_stats["oldest_ts"],
		)

	remove_enrollment_state = False
	try:
		async with httpx2.AsyncClient(
			timeout=30.0,
			verify=tls_verify,
		) as client:
			# Enrollment phase
			if state is None:
				current_config_version = None
				enroll_config: dict[str, Any] | None = None
				session_secret: str | None = None
				enrolled = False
				for attempt in range(1, ENROLLMENT_RETRY_ATTEMPTS + 1):
					enroll_res = await _enroll(
						client,
						master_url,
						token_str,
						cert_pem,
						api_secret,
						cert_fingerprint,
					)
					if enroll_res.success:
						enrolled = True
						enroll_config = enroll_res.config
						session_secret = enroll_res.session_secret
						break
					if enroll_res.fatal:
						# Permanent error (token invalid, node deleted) — no point retrying
						break
					if attempt >= ENROLLMENT_RETRY_ATTEMPTS:
						break

					# Exponential backoff with jitter to avoid thundering herd
					delay = min(2 ** (attempt - 1), 30) * random.uniform(0.8, 1.2)  # noqa: S311  (timing jitter, not security-relevant)
					_log.warning(
						"Enrollment attempt %d/%d failed, retrying in %.1fs",
						attempt,
						ENROLLMENT_RETRY_ATTEMPTS,
						delay,
					)
					if await _interruptible_sleep(delay, shutdown_event):
						break

				if not enrolled:
					# Enrollment failure without cached state is fatal.
					_log.critical("Enrollment failed and no cached state available — exiting")
					sys.exit(1)
				# Replace the enrollment api_secret with the session secret
				# returned by the master.  This makes the enrollment token
				# worthless — an attacker who captured it cannot authenticate.
				if not session_secret:
					if os.getenv("WIREBUDDY_ALLOW_LEGACY_NODE_SECRET") != "1":
						_log.critical("Master did not return a session secret; refusing to persist enrollment secret")
						sys.exit(1)
					_log.warning("Using enrollment secret as node API secret due to explicit legacy override")
				else:
					# Store a hash of the original token secret so we can detect
					# genuinely new tokens on future restarts.
					node_state["enrollment_secret_hash"] = hashlib.sha256(api_secret.encode("utf-8")).hexdigest()
					api_secret = session_secret
					node_state["api_secret"] = api_secret
					# Log first 8 chars of the new secret hash for debugging
					new_secret_hash = hashlib.sha256(api_secret.encode("utf-8")).hexdigest()
					_log.info("Switched to session secret (hash=%s...)", new_secret_hash[:8])

				node_state["config_version"] = current_config_version
				await asyncio.to_thread(_save_state, node_state)

				if enroll_config is not None:
					try:
						current_config_version = await asyncio.to_thread(apply_config, enroll_config)
						if current_config_version is not None:
							node_state["config_version"] = current_config_version
							await asyncio.to_thread(_save_state, node_state)
					except Exception as exc:
						_log.warning("Initial config apply after enrollment failed: %s", exc)

				if current_config_version is None:
					_log.info("Enrollment completed without config payload, fetching full config...")
					try:
						for attempt in range(2):
							try:
								current_config_version = await _pull_config(
									client,
									master_url,
									None,
									api_secret,
									cert_fingerprint,
								)
								break
							except httpx2.HTTPStatusError as exc:
								if attempt == 0 and exc.response.status_code == 401 and session_secret:
									_log.info("Session secret not ready yet; retrying config pull once")
									await asyncio.sleep(SESSION_PROPAGATION_DELAY)
									continue
								_log.warning("Initial config pull after enrollment failed: %s", exc)
								break
					except Exception as exc:
						_log.exception("Unexpected error during initial config pull: %s", exc)
					else:
						if current_config_version is not None:
							node_state["config_version"] = current_config_version
							await asyncio.to_thread(_save_state, node_state)

				_log.info("Enrollment successful, starting sync loop")
			else:
				if state.get("master_ca_file") != master_ca_file:
					await asyncio.to_thread(_save_state, node_state)
				_log.info("Already enrolled, resuming sync loop")

				# Always force a full config pull on daemon restart. A cheap
				# "is any interface running" check is not sufficient: it cannot
				# tell a fully-applied config from a partially-applied one
				# (e.g. wg0 up but wg1 missing after a crash), and it can also
				# false-positive on a WireGuard interface unrelated to WireBuddy.
				if current_config_version:
					_log.info("Daemon restarted — forcing full config pull to verify runtime state")
					current_config_version = None

				# Initial config pull on resume (before entering loop)
				# This ensures we have config even if heartbeat fails
				if current_config_version is None:
					_log.info("Pulling initial config...")
					try:
						current_config_version = await _pull_config(
							client,
							master_url,
							None,  # Force full pull (no ETag)
							api_secret,
							cert_fingerprint,
						)
						if current_config_version:
							node_state["config_version"] = current_config_version
							await asyncio.to_thread(_save_state, node_state)
					except Exception as exc:
						_log.warning("Initial config pull failed: %s", exc)

			# Debug: log which secret hash will be used for authentication
			_log.debug(
				"Using api_secret hash=%s... for sync requests",
				hashlib.sha256(api_secret.encode("utf-8")).hexdigest()[:8],
			)

			# Start SSE listener for instant push notifications
			config_changed_event = asyncio.Event()
			config_command_ids: deque[int] = deque()
			node_removed_event = asyncio.Event()  # Set when 401 auth failures indicate node removal
			speedtest_requested_event = asyncio.Event()  # Set when master requests on-demand speedtest
			speedtest_requested_command_ids: deque[int | None] = deque()
			sse_connected_event = asyncio.Event()  # Tracks whether SSE is currently connected
			sse_task = asyncio.create_task(
				_sse_listener(
					master_url,
					api_secret,
					cert_fingerprint,
					master_ca_file,
					config_changed_event,
					config_command_ids,
					shutdown_event,
					node_removed_event,
					speedtest_requested_event,
					speedtest_requested_command_ids,
					sse_connected_event,
				)
			)

			# Start daily speedtest scheduler
			speedtest_task = asyncio.create_task(
				_speedtest_scheduler(
					client,
					master_url,
					api_secret,
					cert_fingerprint,
					shutdown_event,
				)
			)

			# Start on-demand speedtest handler (triggered via SSE from master)
			speedtest_on_demand_task = asyncio.create_task(
				_speedtest_on_demand_handler(
					client,
					master_url,
					api_secret,
					cert_fingerprint,
					speedtest_requested_event,
					speedtest_requested_command_ids,
					shutdown_event,
				)
			)

			# Sync loop
			backoff = 1
			consecutive_401_failures = 0  # Track auth failures to detect removal
			last_saved_state = dict(node_state)  # Track for write guard
			try:
				while not shutdown_event.is_set():
					# Check if the master explicitly signalled node removal
					if node_removed_event.is_set():
						_log.warning("Node removal signal received from master — scheduling local state cleanup")
						remove_enrollment_state = True
						shutdown_event.set()
						break

					_log.debug("Sync loop: iteration start")
					heartbeat_failed = False
					config_failed = False

					# Check if SSE triggered a config change
					config_push_received = config_changed_event.is_set()
					if config_push_received:
						config_changed_event.clear()
						_log.info("Config push received via SSE — pulling config immediately")

					# Sample WireGuard stats ONCE per iteration (avoid double syscalls)
					# Note: Heartbeat will handle both queue delivery and live peer_stats submission
					wg_dump: dict[str, Any] = {}
					try:
						wg_dump = await asyncio.to_thread(get_wg_dump)
					except Exception as exc:
						_log.debug("Failed to sample WG metrics: %s", exc)

					# Build peer stats list once — used for both queue and heartbeat
					peer_stats_list = [
						{
							"public_key": pub_key,
							"endpoint": stats.get("endpoint"),
							"latest_handshake": stats.get("latest_handshake"),
							"transfer_rx": stats.get("transfer_rx", 0),
							"transfer_tx": stats.get("transfer_tx", 0),
						}
						for pub_key, stats in wg_dump.items()
					]
					if peer_stats_list:
						try:
							await asyncio.to_thread(enqueue_peer_traffic, metrics_queue_conn, peer_stats_list)
						except Exception as exc:
							_log.debug("Failed to enqueue peer metrics: %s", exc)

					try:
						_log.debug("Sync loop: sending heartbeat...")
						await _push_heartbeat(
							client,
							master_url,
							api_secret,
							cert_fingerprint,
							metrics_queue_conn,
							peer_stats_list,  # Pass pre-built list (avoid duplicate comprehension)
						)
						_log.debug("Sync loop: heartbeat OK")
						consecutive_401_failures = 0  # Reset on success
					except httpx2.HTTPStatusError as exc:
						detail = _extract_error_detail(exc.response)
						_log.warning("Heartbeat failed: HTTP %d (detail: %s)", exc.response.status_code, detail)
						heartbeat_failed = True
						if exc.response.status_code == 401:
							consecutive_401_failures += 1
							if consecutive_401_failures >= _MAX_AUTH_FAILURES:
								# Do NOT treat this as node removal: a stale session
								# secret, clock skew, or a transient master-side auth
								# issue looks identical to removal here. Fail closed
								# (stop syncing) but keep local state/cert intact —
								# only an explicit node_removed event should wipe them.
								_log.critical(
									"Multiple consecutive 401 errors (%d) — authentication repeatedly rejected; stopping with local state intact",
									consecutive_401_failures,
								)
								shutdown_event.set()
						else:
							consecutive_401_failures = 0  # Reset on non-auth errors
					except httpx2.HTTPError as exc:
						_log.warning("Heartbeat failed: %s", exc)
						heartbeat_failed = True
					except Exception as exc:
						_log.exception("Unexpected heartbeat failure: %s", exc)
						heartbeat_failed = True

					try:
						# Always try to pull config, regardless of heartbeat status
						# Config and heartbeat are separate concerns - a heartbeat failure
						# shouldn't block getting the initial/updated configuration
						_log.debug("Sync loop: pulling config...")
						should_ack_config_commands = config_push_received or bool(config_command_ids)
						new_version = await _pull_config(
							client,
							master_url,
							current_config_version,
							api_secret,
							cert_fingerprint,
						)
						if new_version is not None:
							_log.debug("Sync loop: config updated to %s...", new_version[:16])
							current_config_version = new_version
							node_state["config_version"] = current_config_version
							# Write guard: only save if state actually changed
							if node_state != last_saved_state:
								await asyncio.to_thread(_save_state, node_state)
								last_saved_state = dict(node_state)
						else:
							_log.debug("Sync loop: config unchanged")
						if should_ack_config_commands and config_command_ids:
							await _ack_pending_command_ids(
								config_command_ids,
								client,
								master_url,
								api_secret,
								cert_fingerprint,
							)

					except httpx2.HTTPStatusError as exc:
						detail = _extract_error_detail(exc.response)
						_log.warning("Config sync error: HTTP %d (detail: %s)", exc.response.status_code, detail)
						config_failed = True
					except httpx2.HTTPError as exc:
						_log.warning("Config sync error: %s", exc)
						config_failed = True
					except Exception as exc:
						_log.exception("Unexpected error while pulling config: %s", exc)
						config_failed = True

					if heartbeat_failed or config_failed:
						# Exponential backoff with jitter
						backoff = min(backoff * 2, 60)
						wait_time = backoff * random.uniform(0.8, 1.2)  # noqa: S311  (timing jitter, not security-relevant)
						if config_failed:
							_log.warning("Retrying config pull in %.1fs", wait_time)
					else:
						backoff = 1  # Reset on success
						# Adaptive polling: use fast interval when SSE is disconnected
						# to ensure near-real-time config updates even without SSE push
						if sse_connected_event.is_set():
							wait_time = SYNC_INTERVAL
						else:
							wait_time = SYNC_INTERVAL_FAST
							_log.debug("SSE disconnected — using fast polling interval (%ds)", SYNC_INTERVAL_FAST)

					_log.debug("Sync loop: waiting %.1fs (backoff=%d)", wait_time, backoff)

					# Wait for interval with interruptible check for events
					while wait_time > 0 and not shutdown_event.is_set() and not config_changed_event.is_set():
						sleep_chunk = min(1.0, wait_time)
						if await _interruptible_sleep(sleep_chunk, shutdown_event):
							break  # Shutdown requested
						wait_time -= sleep_chunk

					if shutdown_event.is_set():
						_log.debug("Sync loop: shutdown requested")
						break
					# If config_changed_event is set, loop continues immediately
					_log.debug("Sync loop: continuing iteration")

			except Exception as exc:
				_log.exception("Sync loop crashed with unexpected error: %s", exc)
				raise
			finally:
				if node_removed_event.is_set():
					remove_enrollment_state = True
				await _cancel_tasks(sse_task, speedtest_task, speedtest_on_demand_task)
	finally:
		_log.info("Closing metrics queue...")
		close_queue(metrics_queue_conn)
		_log.info("Shutting down WireGuard interfaces...")
		try:
			await asyncio.to_thread(shutdown_all_interfaces)
			wg_teardown_ok = True
		except Exception:
			_log.exception("Failed to shut down WireGuard interfaces cleanly")
			wg_teardown_ok = False
		if remove_enrollment_state:
			if wg_teardown_ok:
				try:
					await asyncio.to_thread(_clear_enrollment_state)
				except Exception:
					_log.exception("Failed to clear enrollment state during shutdown")
			else:
				# Do not delete local credentials while a WireGuard interface may
				# still be active in the host namespace: without state/cert, the
				# daemon could no longer manage (or even identify) that runtime
				# interface on the next start.
				_log.critical("Skipping enrollment state removal: WireGuard interface teardown failed, leaving state intact for a retry on next start")
		_log.info("Node daemon stopped")


async def _enroll(
	client: httpx2.AsyncClient,
	master_url: str,
	enrollment_token: str,
	cert_pem: bytes,
	api_secret: str,
	cert_fingerprint: str,
) -> EnrollResult:
	"""Enroll with the master.

	Returns:
		EnrollResult on success or if properly enrolled, or on failure.
	"""
	_log.info("Enrolling with master at %s...", master_url)
	try:
		resp = await client.post(
			f"{master_url}/api/nodes/enroll",
			headers=_build_request_headers(api_secret, cert_fingerprint),
			json={
				"enrollment_token": enrollment_token,
				"cert_pem": cert_pem.decode("utf-8"),
			},
		)
		if resp.status_code == 409:
			# 409 = Node enrolled with different certificate — cannot recover automatically.
			# User needs to delete the node on master and re-create with fresh token.
			_log.error(
				"Enrollment rejected: Node is enrolled with a different certificate. Delete the node in the master UI and generate a new enrollment token."
			)
			return EnrollResult(success=False, config=None, config_version=None, session_secret=None, fatal=True)
		resp.raise_for_status()
		data = resp.json()
		config = data.get("data", {})
		session_secret = config.pop("session_secret", None) if config else None
		version = config.get("config_version") if isinstance(config, dict) else None
		if session_secret:
			_log.info("Received session secret from master (enrollment token is now invalidated)")
		return EnrollResult(success=True, config=config or None, config_version=version, session_secret=session_secret)
	except httpx2.HTTPStatusError as exc:
		status_code = exc.response.status_code
		detail = _extract_error_detail(exc.response)
		# 401 = invalid/expired token, 404 = node deleted on master — both permanent
		if status_code in (401, 404):
			_log.error(
				"Enrollment rejected by master (HTTP %d): %s — enrollment token is invalid or expired",
				status_code,
				detail or "no details",
			)
			return EnrollResult(success=False, config=None, config_version=None, session_secret=None, fatal=True)
		_log.error("Enrollment HTTP error %d: %s", status_code, detail or exc.response.text[:200])
		return EnrollResult(success=False, config=None, config_version=None, session_secret=None)
	except (httpx2.ConnectTimeout, httpx2.ReadTimeout, httpx2.WriteTimeout) as exc:
		_log.error("Enrollment timeout: %s", type(exc).__name__)
		return EnrollResult(success=False, config=None, config_version=None, session_secret=None)
	except httpx2.ConnectError:
		_log.error("Enrollment connection failed: master unreachable")
		return EnrollResult(success=False, config=None, config_version=None, session_secret=None)
	except Exception as exc:
		_log.exception("Enrollment failed: %s", exc)
		return EnrollResult(success=False, config=None, config_version=None, session_secret=None)


async def _push_heartbeat(
	client: httpx2.AsyncClient,
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	metrics_queue_conn: sqlite3.Connection,
	peer_stats: list[dict[str, Any]] | None = None,
) -> None:
	"""Push heartbeat with queued metrics to master.

	Implements reliable at-least-once delivery:
	1. Get pending metrics batch from local queue
	2. Send to master with sequence numbers
	3. Delete only metrics that master ACKed

	Args:
		client: Shared HTTP client used for the call to the master.
		master_url: Base URL of the master this node is enrolled with.
		api_secret: Node API secret authenticating the heartbeat.
		cert_fingerprint: Pinned certificate fingerprint of the master.
		metrics_queue_conn: Connection to the local metrics queue the batch is
		                    read from and ACKed rows are deleted from.
		peer_stats: Pre-built peer stats list. If None or empty, heartbeat
		            is sent without peer stats.
	"""
	uptime = await asyncio.to_thread(_get_uptime)

	pending_batch = await asyncio.to_thread(get_pending_batch, metrics_queue_conn)
	metrics_batch = serialize_batch_for_api(pending_batch)

	pending_count = len(pending_batch)
	if pending_count > 0:
		_log.debug(
			"Heartbeat: sending %d metrics (seq %s-%s)",
			pending_count,
			metrics_batch["seq_from"],
			metrics_batch["seq_to"],
		)

	resp = await client.post(
		f"{master_url}/api/nodes/heartbeat",
		headers=_build_request_headers(api_secret, cert_fingerprint),
		json={
			"uptime": uptime,
			"version": get_version(),
			"peer_stats": peer_stats or [],
			"metrics_batch": metrics_batch,
		},
	)
	resp.raise_for_status()

	# Handle ACK: delete confirmed metrics from local queue
	try:
		data = resp.json()
		acked_seq = data.get("data", {}).get("acked_seq")
		if acked_seq is not None:
			if not isinstance(acked_seq, int):
				raise RuntimeError("Invalid ACK sequence from master")
			if pending_count > 0 and acked_seq > metrics_batch["seq_to"]:
				raise RuntimeError("Invalid ACK sequence from master")
			deleted = await asyncio.to_thread(ack_up_to_seq, metrics_queue_conn, acked_seq)
			if deleted > 0:
				_log.debug("Heartbeat ACK: master confirmed %d metrics (up to seq %d)", deleted, acked_seq)
	except Exception as exc:
		_log.warning("Failed to process heartbeat ACK: %s", exc)


async def _aiter_bounded_lines(response: httpx2.Response, max_line_size: int):
	"""Yield decoded text lines from a streaming response with a bounded buffer.

	httpx2's aiter_lines() buffers a full line in memory before yielding it,
	so a line with no newline could grow unboundedly before any size check
	runs. This reads raw bytes instead and enforces max_line_size on the
	in-progress buffer as data arrives. Lines end with CRLF, LF or CR, as
	the SSE specification allows.
	"""
	buf = bytearray()
	# A CR may be the first half of a CRLF split across two chunks.
	skip_lf = False
	async for chunk in response.aiter_bytes():
		buf.extend(chunk)
		while True:
			if skip_lf and buf:
				if buf[0] == 0x0A:
					del buf[0]
				skip_lf = False
			match = _SSE_LINE_END_RE.search(buf)
			if match is None:
				break
			end_idx = match.start()
			if end_idx > max_line_size:
				raise RuntimeError("SSE line exceeds maximum size")
			raw_line = bytes(buf[:end_idx])
			skip_lf = buf[end_idx] == 0x0D
			del buf[: end_idx + 1]
			yield raw_line.decode("utf-8", errors="replace")
		if len(buf) > max_line_size:
			raise RuntimeError("SSE line exceeds maximum size")
	if buf:
		yield bytes(buf).decode("utf-8", errors="replace")


async def _sse_listener(
	master_url: str,
	api_secret: str,
	cert_fingerprint: str,
	master_ca_file: str | None,
	config_changed_event: asyncio.Event,
	config_command_ids: deque[int],
	shutdown_event: asyncio.Event,
	node_removed_event: asyncio.Event,
	speedtest_requested_event: asyncio.Event,
	speedtest_requested_command_ids: deque[int | None],
	sse_connected_event: asyncio.Event | None = None,
) -> None:
	"""Listen for Server-Sent Events from master for instant config push.

	When a config_changed event is received, queues its command id and
	sets config_changed_event to trigger an immediate config pull.

	When a restart_requested event is received, sets shutdown_event
	to trigger a graceful restart (Docker/systemd will restart the daemon).

	When a node_removed event is received, it signals the main task to
	perform ordered cleanup and state removal.

	When a run_speedtest event is received, it queues the command for the
	on-demand speedtest handler.

	Args:
		master_url: Base URL of the master to subscribe to.
		api_secret: Node API secret authenticating the SSE subscription.
		cert_fingerprint: Pinned certificate fingerprint of the master.
		master_ca_file: CA file path (if custom CA configured) for creating fresh SSL context
		config_changed_event: Set when the master announces a new config version.
		config_command_ids: Queue the announced config command ids are appended to.
		shutdown_event: Set on a restart_requested event to end the daemon gracefully.
		node_removed_event: Set on a node_removed event so the main task can run cleanup.
		speedtest_requested_event: Set when the master requests an on-demand speedtest.
		speedtest_requested_command_ids: Queue the speedtest command ids are appended to.
		sse_connected_event: Optional event set once the stream is established (used by tests).

	Uses a persistent client to avoid TLS handshake overhead on reconnect.
	"""
	_log.debug("SSE listener task started")
	reconnect_delay = 1
	consecutive_401_count = 0  # Track auth failures

	try:
		# Create fresh SSL context for this client (avoid sharing state)
		sse_tls_context, _ = _create_ssl_context(master_ca_file)
		sse_timeout = httpx2.Timeout(connect=10.0, read=None, write=10.0, pool=10.0)

		# Create client outside loop to reuse connections and avoid TLS overhead
		async with httpx2.AsyncClient(
			timeout=sse_timeout,
			verify=sse_tls_context,  # Use fresh context
		) as sse_client:
			while not shutdown_event.is_set():
				try:
					_log.info("Connecting to master SSE event stream...")
					async with sse_client.stream(
						"GET",
						f"{master_url}/api/nodes/events",
						headers=_build_request_headers(api_secret, cert_fingerprint),
					) as response:
						if response.status_code != 200:
							_log.warning("SSE connection failed: HTTP %d", response.status_code)
							raise httpx2.HTTPStatusError(
								f"SSE failed with {response.status_code}",
								request=response.request,
								response=response,
							)

						_log.info("SSE event stream connected — config changes will be pushed instantly")
						reconnect_delay = 1  # Reset on successful connection
						consecutive_401_count = 0  # Reset on successful connection

						# Signal that SSE is connected (sync loop uses normal interval)
						if sse_connected_event is not None:
							sse_connected_event.set()

						event_type: str | None = None
						event_buffer: list[str] = []
						try:
							async for raw_line in _aiter_bounded_lines(response, _MAX_SSE_EVENT_SIZE):
								if shutdown_event.is_set():
									break

								line = raw_line.rstrip("\n")
								if line.startswith(":"):
									continue  # Comment or keepalive

								if line.startswith("event:"):
									event_type = line[6:].strip()
								elif line.startswith("data:"):
									chunk = line[5:].strip()
									if sum(len(part) for part in event_buffer) + len(chunk) > _MAX_SSE_EVENT_SIZE:
										raise RuntimeError("SSE event too large")
									event_buffer.append(chunk)
								elif line == "":
									if event_type and event_buffer:
										data = "\n".join(event_buffer)
										command_id = _extract_command_id(data)
										if event_type == "config_changed":
											_log.info("Received config_changed event from master")
											if command_id is not None:
												if len(config_command_ids) < _MAX_PENDING_CONFIG_COMMANDS:
													config_command_ids.append(command_id)
												else:
													_log.warning(
														"Too many pending config_changed acks (%d) — dropping ack for command_id=%s",
														len(config_command_ids),
														command_id,
													)
											config_changed_event.set()
										elif event_type == "restart_requested":
											_log.warning("Received restart_requested event from master — initiating graceful shutdown")
											# Set shutdown_event (the actual handling) before ACKing,
											# so the command is only ACKed once it cannot be lost —
											# matching _ack_node_command's "after the node handled
											# it" contract instead of only "accepted".
											shutdown_event.set()
											if command_id is not None:
												await _ack_node_command(sse_client, master_url, api_secret, cert_fingerprint, command_id)
											return
										elif event_type == "node_removed":
											_log.warning("Received node_removed event from master — scheduling shutdown")
											node_removed_event.set()
											shutdown_event.set()
											return
										elif event_type == "run_speedtest":
											if len(speedtest_requested_command_ids) >= _MAX_PENDING_SPEEDTEST_COMMANDS:
												_log.warning(
													"Ignoring run_speedtest event: %d already pending",
													len(speedtest_requested_command_ids),
												)
											else:
												_log.info("Received run_speedtest event from master — queueing on-demand speedtest")
												speedtest_requested_command_ids.append(command_id)
												speedtest_requested_event.set()
									event_type = None
									event_buffer.clear()
						finally:
							if sse_connected_event is not None:
								sse_connected_event.clear()

				except httpx2.HTTPStatusError as exc:
					# Signal SSE disconnected so sync loop switches to fast polling
					if sse_connected_event is not None:
						sse_connected_event.clear()
					if exc.response.status_code == 401:
						consecutive_401_count += 1
						detail = _extract_error_detail(exc.response)
						detail_msg = f": {detail}" if detail else ""
						_log.error("SSE authentication failed (consecutive: %d)%s", consecutive_401_count, detail_msg)
						if consecutive_401_count >= _MAX_AUTH_FAILURES:
							# See heartbeat 401 handling above: repeated auth failures
							# are not proof of removal, so stop without wiping state.
							_log.critical("Multiple SSE auth failures — stopping with local state intact")
							shutdown_event.set()
							return
					else:
						consecutive_401_count = 0  # Reset on non-auth errors
						detail = _extract_error_detail(exc.response)
						detail_msg = f" - {detail}" if detail else ""
						_log.warning("SSE HTTP error: %d%s", exc.response.status_code, detail_msg)
				except (
					httpx2.ConnectError,
					httpx2.ReadError,
					httpx2.ReadTimeout,
					httpx2.WriteTimeout,
					httpx2.RemoteProtocolError,
				) as exc:
					_log.warning("SSE connection error: %s", exc)
					# Signal SSE disconnected so sync loop switches to fast polling
					if sse_connected_event is not None:
						sse_connected_event.clear()
				except asyncio.CancelledError:
					_log.debug("SSE listener cancelled")
					return
				except Exception as exc:
					_log.exception("Unexpected SSE error: %s", exc)

				if shutdown_event.is_set():
					break

				# Exponential backoff with jitter
				jittered_delay = reconnect_delay * random.uniform(0.8, 1.2)  # noqa: S311  (timing jitter, not security-relevant)
				_log.info("SSE reconnecting in %.1fs...", jittered_delay)
				if await _interruptible_sleep(jittered_delay, shutdown_event):
					break  # Shutdown requested

				reconnect_delay = min(reconnect_delay * 2, _MAX_RECONNECT_DELAY)
	except Exception as exc:
		_log.exception("SSE listener task failed with unexpected error: %s", exc)
		raise
	finally:
		_log.debug("SSE listener task stopped")


async def _pull_config(
	client: httpx2.AsyncClient,
	master_url: str,
	current_version: str | None,
	api_secret: str,
	cert_fingerprint: str,
) -> str | None:
	"""Pull config from master. Returns new version if changed, else None."""
	params = {}
	if current_version:
		params["version"] = current_version

	async with client.stream(
		"GET",
		f"{master_url}/api/nodes/config",
		headers=_build_request_headers(api_secret, cert_fingerprint),
		params=params,
	) as resp:
		resp.raise_for_status()
		body = await _read_limited_response(resp, _MAX_CONFIG_SIZE)
	data = json.loads(body)
	if not isinstance(data, dict):
		raise RuntimeError("Invalid config response: expected JSON object")

	config = data.get("data")
	if config is None:
		# 304-equivalent: config unchanged
		return None
	if not isinstance(config, dict):
		raise RuntimeError("Invalid config response: data must be an object")

	interfaces = config.get("interfaces", [])
	peers = config.get("peers", [])
	if not isinstance(interfaces, list) or not isinstance(peers, list):
		raise RuntimeError("Invalid config response: interfaces and peers must be lists")

	_log.info("Received config from master: peers=%d interfaces=%d", len(peers), len(interfaces))
	new_version = await asyncio.to_thread(apply_config, config)
	_log.info("Applied new config (version=%s...)", new_version[:16] if new_version else "none")
	return new_version


def _get_uptime() -> float | None:
	"""Read system uptime in seconds."""
	try:
		with Path("/proc/uptime").open(encoding="ascii") as f:
			return float(f.read().split()[0])
	except OSError, ValueError:
		return None


def run() -> None:
	"""CLI wrapper that owns the event loop for standalone daemon execution."""
	asyncio.run(main())


if __name__ == "__main__":
	run()
