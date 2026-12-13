#!/usr/bin/env python3
#
# app/tasks/scheduled.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Scheduled background tasks for WireBuddy.

This module contains all scheduler task implementations, extracted from the
main lifespan closure to improve testability and maintainability.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from ..db import tsdb
from ..db.sqlite_runtime import db_call
from ..models.peers import WG_KEY_RE
from ..utils.binaries import first_executable
from ..utils.speedtest_window import seconds_until_next_day_window as _seconds_until_next_day_window
from ..utils.speedtest_window import seconds_until_night_window as _seconds_until_night_window
from ..utils.subprocess import run_command
from ..utils.time import utcnow
from .db_inputs import (
	check_adblocker_timer_sync,
	load_blocklist_update_inputs_sync,
	load_peer_identity_map_sync,
	parse_wg_dump_counters,
	persist_peer_last_seen_sync,
	read_blocklist_enabled_sync,
	read_country_traffic_inputs_sync,
	read_dns_retention_days_sync,
	read_tsdb_retention_plan_sync,
	reload_unbound_for_adblocker_async,
	should_unbound_run_sync,
)

if TYPE_CHECKING:
	from .. import main

_log = logging.getLogger(__name__)

# Constants
_PEER_CONNECTION_THRESHOLD_SECONDS = 180
_SPEEDTEST_EXECUTION_TIMEOUT_SECONDS = 600.0
_WG_CHECK_TIMEOUT_SECONDS = 5.0
_GEOIP_RETRY_SECONDS = 3600.0
# Set by update_geoip while a database is missing or unusable; read by geoip_next_delay.
_geoip_retry_pending = False
_PEER_STATE_MAX_SIZE = 100_000
_WG_BINARY_CANDIDATES = (
	Path("/usr/bin/wg"),
	Path("/usr/local/bin/wg"),
)


def _evict_peer_state_entries(peer_connection_state: OrderedDict[str, bool]) -> int:
	"""Evict the oldest 10% of peer state entries.

	Each ``popitem(last=False)`` call is O(1); up to 10% of the configured
	maximum entries are removed in one call. Returns the number of entries
	evicted.
	"""
	evict_target = max(1, _PEER_STATE_MAX_SIZE // 10)
	evicted = 0

	while evicted < evict_target and peer_connection_state:
		peer_connection_state.popitem(last=False)
		evicted += 1
	return evicted


def _resolve_wg_binary() -> str | None:
	"""Resolve a trusted WireGuard binary path without PATH lookup."""
	return first_executable(_WG_BINARY_CANDIDATES)


async def update_blocklists(ctx: main.LifespanContext) -> None:
	"""Scheduled task: download and apply blocklists."""
	from ..dns import unbound as _unbound

	if not _unbound.is_unbound_installed():
		return

	try:

		def _read_inputs():
			enabled = read_blocklist_enabled_sync(ctx.cfg.db_path)
			if not enabled:
				return None
			return load_blocklist_update_inputs_sync(ctx.cfg.db_path)

		inputs = await asyncio.to_thread(_read_inputs)
		if not inputs:
			return

		urls, custom_rules_text = inputs
		ok, msg = await _unbound.update_blocklists(urls, custom_rules_text=custom_rules_text)
		if not ok:
			raise RuntimeError(f"blocklist update failed: {msg}")
		restarted, restart_msg = await _unbound.restart()
		if not restarted:
			raise RuntimeError(f"Unbound restart after blocklist update failed: {restart_msg}")
		_log.info("BLOCKLIST_UPDATE %s", msg)
	except Exception as exc:
		# Re-raised so the scheduler records a failure (fail_count, backoff, no last_success).
		_log.error("BLOCKLIST_UPDATE failed: %s", exc, exc_info=True)
		raise


async def maintain_tsdb(ctx: main.LifespanContext) -> None:
	"""Scheduled task: prune/rotate/compress TSDB series."""
	from ..dns import ingestion as dns_ingestion

	try:

		def _read_all_retention():
			return (
				*read_tsdb_retention_plan_sync(ctx.cfg.db_path),
				read_dns_retention_days_sync(ctx.cfg.db_path),
			)

		tsdb_ret, synthetic_retention, dns_ret = await asyncio.to_thread(_read_all_retention)
		stats = await asyncio.to_thread(tsdb.run_maintenance, ctx.cfg.tsdb_dir, tsdb_ret, synthetic_retention)
		dns_retention = await asyncio.to_thread(dns_ingestion.enforce_dns_log_retention, ctx.cfg.dns_dir, dns_ret)

		_log.info(
			"TSDB_MAINTENANCE series=%d rotated=%d pruned=%d dns_deleted=%d",
			stats.get("series", 0),
			stats.get("rotated", 0),
			stats.get("pruned", 0),
			(dns_retention or {}).get("deleted_files", 0),
		)
	except Exception as exc:
		_log.error("TSDB_MAINTENANCE failed: %s", exc, exc_info=True)
		raise


async def sample_tsdb_metrics(ctx: main.LifespanContext) -> None:
	"""Scheduled task: sample WireGuard transfer counters into TSDB."""
	try:
		peer_counters = await _get_wg_peer_counters()
		if peer_counters is None:
			return
		if not peer_counters:
			return

		now = time.time()
		# Snapshot for thread-safe comparison — mutations happen in async context below
		state_snapshot = dict(ctx.peer_connection_state)

		def _write_and_detect_changes():
			points = 0
			failures = 0
			candidates: list[tuple[str, bool]] = []
			for public_key, (rx, tx, latest_handshake, _client_ip) in peer_counters.items():
				if WG_KEY_RE.fullmatch(public_key) is None:
					_log.warning("TSDB_SAMPLE skipped invalid WireGuard public key: %r", public_key[:16])
					continue
				try:
					tsdb.append_point(ctx.cfg.tsdb_dir, peer_key=public_key, metric="rx_bytes", value=rx)
					tsdb.append_point(ctx.cfg.tsdb_dir, peer_key=public_key, metric="tx_bytes", value=tx)
					points += 2
					if latest_handshake > 0:
						tsdb.append_point(ctx.cfg.tsdb_dir, peer_key=public_key, metric="latest_handshake", value=latest_handshake)
						points += 1
				except Exception as exc:
					failures += 1
					_log.warning("TSDB_SAMPLE write failed for %s: %s", public_key[:16], exc, exc_info=True)
					continue

				if latest_handshake > 0:
					handshake_age = max(0.0, now - latest_handshake)
					is_connected = handshake_age < _PEER_CONNECTION_THRESHOLD_SECONDS
					if is_connected != state_snapshot.get(public_key, False):
						candidates.append((public_key, is_connected))
			return points, failures, candidates

		_points, failures, candidates = await asyncio.to_thread(_write_and_detect_changes)
		if failures:
			_log.warning("TSDB_SAMPLE completed with %d per-peer write failure(s)", failures)

		observed = [
			(public_key, latest_handshake, client_ip)
			for public_key, (_rx, _tx, latest_handshake, client_ip) in peer_counters.items()
			if latest_handshake > 0 and WG_KEY_RE.fullmatch(public_key) is not None
		]
		if observed:
			try:
				await asyncio.to_thread(persist_peer_last_seen_sync, ctx.cfg.db_path, observed)
			except Exception:
				_log.warning("TSDB_SAMPLE failed to persist peer last-seen", exc_info=True)

		# asyncio runs one coroutine at a time per loop. Because there is no
		# await between returning from to_thread() and this loop, no other
		# coroutine can mutate peer_connection_state in between these lines.
		state_changes: list[tuple[str, bool]] = []
		for public_key, is_connected in candidates:
			if len(ctx.peer_connection_state) >= _PEER_STATE_MAX_SIZE:
				_evict_peer_state_entries(ctx.peer_connection_state)
			ctx.peer_connection_state[public_key] = is_connected
			ctx.peer_connection_state.move_to_end(public_key)
			state_changes.append((public_key, is_connected))

		if state_changes:
			peer_identity_map = await asyncio.to_thread(load_peer_identity_map_sync, ctx.cfg.db_path, [pk for pk, _ in state_changes])
			for public_key, is_connected in state_changes:
				identity = peer_identity_map.get(public_key)
				status = "CONNECTED" if is_connected else "DISCONNECTED"
				if identity:
					_log.info("PEER_%s name=%s interface=%s public_key=%s", status, identity[0], identity[1], public_key[:16])
				else:
					_log.info("PEER_%s public_key=%s (not in database)", status, public_key[:16])
	except Exception as exc:
		_log.error("TSDB_SAMPLE failed: %s", exc, exc_info=True)


# ASN points whose write failed after the country point was stored; retried with
# their original timestamp. Process-local: a crash loses them (undercount), never doubles.
_PENDING_ASN_MAX = 100
_pending_asn_points: deque[tuple[datetime, dict]] = deque(maxlen=_PENDING_ASN_MAX)
_pending_asn_lock = threading.Lock()


def _flush_pending_asn_points(tsdb_dir: Path) -> None:
	"""Retry ASN points that failed earlier; stop at the first failure to keep order."""
	from ..utils.conntrack import ASN_TRAFFIC_KEY, ASN_TRAFFIC_METRIC

	with _pending_asn_lock:
		while _pending_asn_points:
			at, value = _pending_asn_points[0]
			try:
				tsdb.append_point(tsdb_dir, peer_key=ASN_TRAFFIC_KEY, metric=ASN_TRAFFIC_METRIC, value=value, at=at)
			except Exception as exc:
				_log.warning("COUNTRY_TRAFFIC pending ASN point still not writable: %s", exc)
				return
			_pending_asn_points.popleft()


def _persist_country_sample(tsdb_dir: Path, sample, commit) -> None:
	"""Write a country/ASN sample so a partial failure cannot double-count bytes.

	The country point is the first durable write; once it is stored the baseline is
	advanced even if the ASN write fails, because re-delivering the same deltas would
	count the country bytes twice. A failed ASN point is queued and retried with its
	original timestamp. If the country write itself fails nothing is stored and the
	baseline stays put, so the whole sample is re-delivered.
	"""
	from ..utils.conntrack import ASN_TRAFFIC_KEY, ASN_TRAFFIC_METRIC, GEO_TRAFFIC_KEY, GEO_TRAFFIC_METRIC

	at = utcnow()
	if sample.country:
		tsdb.append_point(tsdb_dir, peer_key=GEO_TRAFFIC_KEY, metric=GEO_TRAFFIC_METRIC, value=sample.country, at=at)
	try:
		if sample.asn:
			tsdb.append_point(tsdb_dir, peer_key=ASN_TRAFFIC_KEY, metric=ASN_TRAFFIC_METRIC, value=sample.asn, at=at)
	except Exception as exc:
		_log.warning("COUNTRY_TRAFFIC ASN write failed, queued for retry: %s", exc, exc_info=True)
		with _pending_asn_lock:
			_pending_asn_points.append((at, sample.asn))
	commit(sample.checkpoint)


async def sample_country_traffic(ctx: main.LifespanContext) -> None:
	"""Scheduled task: sample conntrack -> country + ASN traffic -> TSDB.

	The conntrack sampler keeps a process-local byte baseline, so only the
	process holding sampler leadership reads conntrack and writes TSDB points.
	Every other worker returns early.
	"""
	from ..utils.conntrack import (
		acquire_sampler_leadership,
		commit_country_traffic,
		prepare_country_traffic,
	)

	try:

		def _run():
			if not acquire_sampler_leadership(ctx.cfg.data_dir):
				return
			enabled, peer_ip_map = read_country_traffic_inputs_sync(ctx.cfg.db_path)
			if not enabled:
				return
			# Two-phase: write durably first, then advance the baseline. A failed
			# TSDB write leaves the baseline untouched so the traffic is
			# re-delivered on the next sample instead of being lost.
			_flush_pending_asn_points(ctx.cfg.tsdb_dir)
			sample = prepare_country_traffic(peer_ip_map)
			if sample.is_empty:
				return
			_persist_country_sample(ctx.cfg.tsdb_dir, sample, commit_country_traffic)

		await asyncio.to_thread(_run)
	except Exception as exc:
		_log.warning("COUNTRY_TRAFFIC sample failed: %s", exc, exc_info=True)


async def update_geoip(ctx: main.LifespanContext) -> None:  # noqa: ARG001 - uniform scheduler signature
	"""Scheduled task: check for GeoIP database updates.

	A missing or unusable database is logged as a warning and makes
	``geoip_next_delay`` shorten the wait. A usable pair whose remote check
	was only unconfirmed is warned about but keeps the regular interval.
	"""
	global _geoip_retry_pending
	try:
		from ..utils.geoip import eager_init, refresh_geoip_databases

		usable, confirmed = await asyncio.to_thread(refresh_geoip_databases)
		complete = all(usable.values())
		_geoip_retry_pending = not complete
		if not complete:
			_log.warning(
				"GEOIP_UPDATE incomplete city=%s asn=%s; retrying in %.0fs",
				usable["city"],
				usable["asn"],
				_GEOIP_RETRY_SECONDS,
			)
		elif not confirmed:
			_log.warning("GEOIP_UPDATE remote check unconfirmed; serving the existing databases")
		else:
			_log.info("GEOIP_UPDATE city=%s asn=%s", usable["city"], usable["asn"])
		if any(usable.values()):
			await asyncio.to_thread(eager_init)
	except Exception as exc:
		_geoip_retry_pending = True
		_log.error("GEOIP_UPDATE failed: %s", exc, exc_info=True)


def geoip_next_delay(regular_seconds: float) -> float:
	"""Seconds until the next GeoIP update: short while data is missing, else ``regular_seconds``."""
	return min(regular_seconds, _GEOIP_RETRY_SECONDS) if _geoip_retry_pending else regular_seconds


async def dns_watchdog(ctx: main.LifespanContext) -> None:
	"""Scheduled task: restart Unbound if it crashed."""
	from ..dns import unbound as _unbound

	if not _unbound.is_unbound_installed():
		return

	try:

		async def _should_run():
			return await asyncio.to_thread(should_unbound_run_sync, ctx.cfg.db_path)

		await _unbound.watchdog(_should_run)
	except Exception as exc:
		_log.error("DNS_WATCHDOG failed: %s", exc, exc_info=True)


async def check_adblocker_timer(ctx: main.LifespanContext) -> None:
	"""Scheduled task: re-enable ad-blocker when timed disable expires."""
	try:
		re_enabled = await asyncio.to_thread(check_adblocker_timer_sync, ctx.cfg.db_path)
		if re_enabled:
			_log.info("ADBLOCKER_TIMER timer expired, re-enabling ad-blocker")
			await reload_unbound_for_adblocker_async(ctx.cfg.db_path)
	except Exception as exc:
		_log.warning("ADBLOCKER_TIMER check failed: %s", exc, exc_info=True)


def seconds_until_next_speedtest(now_ts: float | None = None) -> float:
	"""Seconds until the next speedtest slot, asked by the scheduler after every run.

	Inside the night window the run that just happened counts for today, so the
	next slot is the following day's window start. Outside the window the next
	window start is returned. Both include the jitter of the window helpers.
	"""
	delay = _seconds_until_night_window(now_ts=now_ts)
	return delay if delay > 0 else _seconds_until_next_day_window(now_ts=now_ts)


async def get_speedtest_initial_delay(db_path: str) -> tuple[float, float | None, bool]:
	"""Calculate the initial delay before the next scheduled speedtest.

	Returns:
	    A tuple of ``(delay_seconds, hours_since_last_run, is_overdue)`` where:
	    - ``delay_seconds`` is the time until the next night window opens
	    - ``hours_since_last_run`` is ``None`` if no prior run exists
	    - ``is_overdue`` is ``True`` when no prior run exists or the last run was
	      more than 36 hours ago
	"""
	from ..db.sqlite_settings import get_speedtest_last_run_at

	delay = _seconds_until_night_window()

	def _read_last_run_from_db() -> float | None:
		stored = db_call(db_path, get_speedtest_last_run_at)
		return stored.timestamp() if stored is not None else None

	last_run_ts = await asyncio.to_thread(_read_last_run_from_db)
	now = time.time()

	if last_run_ts is None:
		return delay, None, True

	hours_since_last = (now - last_run_ts) / 3600
	is_overdue = hours_since_last > 36

	return delay, hours_since_last, is_overdue


async def _get_wg_peer_counters() -> dict[str, tuple[int, int, int, str | None]] | None:
	"""Get WireGuard peer counters via generic subprocess helper."""
	try:
		wg_binary = _resolve_wg_binary()
		if wg_binary is None:
			_log.warning("WG_COUNTERS skipped: trusted wg binary not found")
			return None
		res = await run_command(wg_binary, "show", "all", "dump", timeout=_WG_CHECK_TIMEOUT_SECONDS)
		if res.returncode != 0:
			return None
		return parse_wg_dump_counters(res.stdout) if res.stdout.strip() else {}
	except Exception as exc:
		_log.debug("WG_COUNTERS failed: %s", exc, exc_info=True)
		return None


async def run_scheduled_speedtest(ctx: main.LifespanContext) -> None:
	"""Scheduled task: run bandwidth measurement safely in the nightly window."""
	if not await _is_speedtest_enabled(ctx):
		return

	# Let the scheduler decide when the daily job runs; don't block a job slot.
	delay = _seconds_until_night_window()
	if delay > 0:
		_log.info("SPEEDTEST_SCHEDULED skipped: outside night window")
		return

	# Execution (protected by cross-process lease)
	await _execute_scheduled_speedtest_run(ctx)


async def _is_speedtest_enabled(ctx: main.LifespanContext) -> bool:
	from ..db.sqlite_settings import get_speedtest_enabled

	return await asyncio.to_thread(db_call, ctx.cfg.db_path, get_speedtest_enabled)


async def _execute_scheduled_speedtest_run(ctx: main.LifespanContext) -> None:
	"""Run a scheduled speedtest behind the cross-process lease guard.

	The lease prevents concurrent or cooldown-violating runs across processes.
	Results are always persisted to TSDB, and the last-run timestamp is written
	even for failures so the scheduler does not immediately retry on the next
	tick.
	"""
	from gillbates_speedtest import (
		DEFAULT_SPEEDTEST_COOLDOWN_SECONDS,
		SpeedtestBusyError,
		SpeedtestCooldownError,
		acquire_speedtest_run_lease_async,
		run_speedtest,
	)

	from ..api.speedtest import SPEEDTEST_TSDB_KEY, SPEEDTEST_TSDB_METRIC
	from ..utils.geoip import resolve_speedtest_server_country

	try:
		lease = await acquire_speedtest_run_lease_async(
			ctx.cfg.tsdb_dir,
			cooldown_seconds=DEFAULT_SPEEDTEST_COOLDOWN_SECONDS,
		)
		async with lease:
			_log.info("SPEEDTEST_SCHEDULED starting bandwidth measurement")
			try:
				async with asyncio.timeout(_SPEEDTEST_EXECUTION_TIMEOUT_SECONDS):
					result = await run_speedtest(country_resolver=resolve_speedtest_server_country)
			except TimeoutError:
				result = {"status": "error", "reason": "Timeout"}
			except Exception as exc:
				_log.warning("SPEEDTEST_SCHEDULED run failed: %s", exc, exc_info=True)
				result = {"status": "error", "reason": str(exc)}

			await asyncio.to_thread(
				tsdb.append_point,
				ctx.cfg.tsdb_dir,
				peer_key=SPEEDTEST_TSDB_KEY,
				metric=SPEEDTEST_TSDB_METRIC,
				value=result,
			)
			# Persist failed runs as well so the UI can surface the failure and the
			# scheduler does not immediately retry on the next tick.
			await asyncio.to_thread(_persist_last_run_to_db, ctx.cfg.db_path)
			if result.get("status") == "ok":
				lease.mark_success()
				_log.info(
					"SPEEDTEST_SCHEDULED result: ↓%.2f ↑%.2f",
					result.get("download_mbit"),
					result.get("upload_mbit"),
				)
			else:
				_log.warning(
					"SPEEDTEST_SCHEDULED completed with non-ok status: %s reason=%s",
					result.get("status"),
					result.get("reason", "unknown"),
				)
	except (SpeedtestBusyError, SpeedtestCooldownError) as exc:
		_log.info("SPEEDTEST_SCHEDULED skipped: %s", exc)
	except Exception:
		# Lease, TSDB write or last-run persistence failed; CancelledError is a BaseException and still propagates.
		_log.exception("SPEEDTEST_SCHEDULED failed outside the measurement")


def _persist_last_run_to_db(db_path: str) -> None:
	"""Persist the current speedtest run timestamp, including failed runs."""
	from ..db.sqlite_settings import set_speedtest_last_run_at

	db_call(db_path, set_speedtest_last_run_at)


async def sample_network_stats(ctx: main.LifespanContext) -> None:
	"""Scheduled task: sample per-interface network statistics into TSDB."""
	from ..api.network_stats import sample_network_stats as do_sample

	try:
		points = await asyncio.to_thread(do_sample, ctx.cfg.tsdb_dir)
		if points > 0:
			_log.debug("NETWORK_STATS_SAMPLE interfaces=%d", points)
	except Exception as exc:
		_log.warning("NETWORK_STATS_SAMPLE failed: %s", exc, exc_info=True)


async def run_scheduled_backup(ctx: main.LifespanContext) -> None:
	"""Scheduled task: create a backup when scheduled backups are enabled."""
	from ..api.backup import is_scheduled_backup_enabled
	from ..api.backup import run_scheduled_backup as do_backup

	try:
		enabled = await asyncio.to_thread(is_scheduled_backup_enabled, ctx.cfg.db_path)
		if not enabled:
			return
		result = await asyncio.to_thread(do_backup, ctx.cfg.data_dir, ctx.cfg.db_path, ctx.cfg.secret_key)
		_log.info("SCHEDULED_BACKUP completed: %s", result.get("filename"))
	except Exception as exc:
		_log.error("SCHEDULED_BACKUP failed: %s", exc, exc_info=True)
		raise


async def monitor_node_health(ctx: main.LifespanContext) -> None:
	"""Scheduled task: mark stale nodes offline when heartbeats stop arriving."""
	from ..db.sqlite_nodes import mark_stale_nodes_offline

	try:
		count = await asyncio.to_thread(
			db_call,
			ctx.cfg.db_path,
			mark_stale_nodes_offline,
			stale_seconds=90,
		)
		if count:
			_log.info("NODE_HEALTH marked %d node(s) offline", count)
	except Exception as exc:
		_log.warning("NODE_HEALTH monitor failed: %s", exc, exc_info=True)
