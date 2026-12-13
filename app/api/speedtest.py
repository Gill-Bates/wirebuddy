#!/usr/bin/env python3
#
# app/api/speedtest.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Speedtest settings and trigger endpoints."""

import asyncio
import logging
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from gillbates_speedtest import (
	DEFAULT_SPEEDTEST_COOLDOWN_SECONDS,
	ProgressCallback,
	ProgressEvent,
	SpeedtestBusyError,
	SpeedtestCooldownError,
	SpeedtestRunLease,
	acquire_speedtest_run_lease_async,
	run_speedtest,
)
from pydantic import BaseModel, field_validator
from starlette.concurrency import run_in_threadpool

from ..db import tsdb
from ..db.sqlite_nodes import get_all_nodes
from ..db.sqlite_runtime import close_connection, connect, transaction
from ..db.sqlite_settings import (
	SPEEDTEST_RETENTION_OPTIONS,
	clear_speedtest_last_results,
	get_node_speedtest_last_results,
	get_speedtest_enabled,
	get_speedtest_last_result,
	get_speedtest_retention_days,
	set_speedtest_enabled,
	set_speedtest_last_result,
	set_speedtest_last_run_at,
	set_speedtest_retention_days,
)
from ..utils.coerce import coerce_db_bool
from ..utils.config import Config
from ..utils.deps import get_config, get_conn
from ..utils.geoip import resolve_speedtest_server_country
from ..utils.rate_limit import RATE_LIMIT_CRITICAL, RATE_LIMIT_HEAVY, RATE_LIMIT_UI_HEAVY, rate_limit
from ..utils.time import utcnow
from ..utils.tsdb_helpers import build_latest_by_node
from .auth import get_current_user, require_admin
from .response import ok_response
from .sse import broadcast_event_to_queues, format_sse_event, format_sse_keepalive

_log = logging.getLogger(__name__)

router = APIRouter(tags=["speedtest"])

# TSDB synthetic key for speedtest results
SPEEDTEST_TSDB_KEY = "__speedtest__"
SPEEDTEST_TSDB_METRIC = "speedtest_result"
SPEEDTEST_RUN_TIMEOUT_SECONDS = 120
SPEEDTEST_HISTORY_DEFAULT_LIMIT = 500
SPEEDTEST_HISTORY_MAX_LIMIT = 5000
SPEEDTEST_TSDB_FETCH_CAP = 10_000
SPEEDTEST_LATEST_SCAN_LIMIT = 200  # newest shared-series points scanned for the master result
SPEEDTEST_PROGRESS_QUEUE_SIZE = 32  # SSE progress event queue capacity
SPEEDTEST_SQLITE_TIMEOUT_SECONDS = 5.0
SPEEDTEST_TSDB_TIMEOUT_SECONDS = 10.0
SPEEDTEST_STREAM_SESSION_TTL = timedelta(minutes=5)

# Time range mapping for history queries; its keys are the accepted range_key values
SPEEDTEST_RANGE_TO_HOURS = {
	"6h": 6,
	"24h": 24,
	"7d": 7 * 24,
	"30d": 30 * 24,
	"90d": 90 * 24,
	"180d": 180 * 24,
	"y1": 365 * 24,
}
_RANGE_KEY_PATTERN = f"^({'|'.join(SPEEDTEST_RANGE_TO_HOURS)})$"


@dataclass(slots=True)
class _SpeedtestStreamSession:
	"""Track one started speedtest run and its SSE subscribers."""

	stream_id: str
	created_at: datetime
	subscribers: set[asyncio.Queue[tuple[str, dict[str, Any]]]] = field(default_factory=set)
	latest_progress: dict[str, Any] | None = None
	result_payload: dict[str, Any] | None = None
	error_payload: dict[str, Any] | None = None
	finished_at: datetime | None = None
	task: asyncio.Task[None] | None = None


def _get_speedtest_stream_sessions(request: Request) -> dict[str, _SpeedtestStreamSession]:
	"""Return the per-process registry of started speedtest streams."""
	sessions = getattr(request.app.state, "speedtest_stream_sessions", None)
	if sessions is None:
		sessions = {}
		request.app.state.speedtest_stream_sessions = sessions
	return sessions


def _prune_speedtest_stream_sessions(sessions: dict[str, _SpeedtestStreamSession]) -> None:
	"""Drop finished sessions after a short grace window."""
	now = utcnow()
	expired_ids = [
		stream_id for stream_id, session in sessions.items() if session.finished_at is not None and now - session.finished_at > SPEEDTEST_STREAM_SESSION_TTL
	]
	for stream_id in expired_ids:
		sessions.pop(stream_id, None)


def _record_speedtest_progress(session: _SpeedtestStreamSession, event: dict[str, Any]) -> None:
	"""Store the latest progress snapshot and broadcast it to subscribers."""
	session.latest_progress = event
	broadcast_event_to_queues(list(session.subscribers), ("progress", event))


def _record_speedtest_result(session: _SpeedtestStreamSession, result: dict[str, Any], stored: bool) -> None:
	"""Store the final run result and notify subscribers."""
	payload = {**result, "stored": stored}
	session.result_payload = payload
	broadcast_event_to_queues(list(session.subscribers), ("result", payload))


def _record_speedtest_error(session: _SpeedtestStreamSession, reason: str) -> None:
	"""Store the terminal error payload and notify subscribers."""
	payload = {"reason": reason}
	session.error_payload = payload
	broadcast_event_to_queues(list(session.subscribers), ("error", payload))


async def _run_speedtest_stream_session(
	session: _SpeedtestStreamSession,
	cfg: Config,
	lease: SpeedtestRunLease,
) -> None:
	"""Run a started speedtest and fan out progress updates to SSE subscribers."""

	async def _on_progress(event: ProgressEvent) -> None:
		_record_speedtest_progress(session, dict(event))

	try:
		async with lease:
			result, stored = await _run_speedtest_core(
				cfg,
				progress_callback=_on_progress,
				persist_last_run_on_failure=False,
			)
			if result.get("status") == "ok":
				# Records the cooldown on release, so the documented 429 cooldown also covers manual runs.
				lease.mark_success()
		_record_speedtest_result(session, result, stored)
	except HTTPException as exc:
		_record_speedtest_error(session, str(exc.detail))
	except Exception:
		_log.exception("SPEEDTEST_STREAM_SESSION_FAILED")
		_record_speedtest_error(session, "Internal task failure")
	finally:
		session.finished_at = utcnow()


async def _stream_speedtest_session(
	request: Request,
	session: _SpeedtestStreamSession,
):
	"""Yield SSE frames for one already-started speedtest session."""
	queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=SPEEDTEST_PROGRESS_QUEUE_SIZE)
	session.subscribers.add(queue)
	try:
		if session.latest_progress is not None:
			yield format_sse_event("progress", session.latest_progress)
		if session.error_payload is not None:
			yield format_sse_event("error", session.error_payload)
			return
		if session.result_payload is not None:
			yield format_sse_event("result", session.result_payload)
			return

		while True:
			if await request.is_disconnected():
				break
			try:
				event_type, payload = await asyncio.wait_for(queue.get(), timeout=30.0)
			except TimeoutError:
				if session.error_payload is not None:
					yield format_sse_event("error", session.error_payload)
					break
				if session.result_payload is not None:
					yield format_sse_event("result", session.result_payload)
					break
				yield format_sse_keepalive()
				continue

			yield format_sse_event(event_type, payload)
			if event_type in {"error", "result"}:
				break
	finally:
		session.subscribers.discard(queue)


class SpeedtestSettingsPayload(BaseModel):
	"""Payload for updating speedtest settings."""

	enabled: bool | None = None


async def _run_in_threadpool_with_timeout(
	timeout_seconds: float,
	func: Any,
	*args: Any,
	**kwargs: Any,
) -> Any:
	"""Run blocking work in the threadpool with a bounded deadline.

	WARNING: the deadline only abandons the await - it cannot cancel the
	worker thread. Use this for read-only work only. For mutations, a timeout
	would report failure (504) while the write still lands afterwards, and
	would release any lease held around the call.
	"""
	async with asyncio.timeout(timeout_seconds):
		return await run_in_threadpool(func, *args, **kwargs)


def _update_speedtest_settings_sync(
	conn: sqlite3.Connection,
	enabled: bool | None,
) -> dict[str, bool]:
	"""Persist speedtest settings using the request-scoped SQLite connection."""
	with transaction(conn, immediate=True):
		if enabled is not None:
			set_speedtest_enabled(conn, enabled)
		return {
			"enabled": get_speedtest_enabled(conn),
		}


def _persist_speedtest_state_sync(
	db_path: Path,
	result: dict[str, Any] | None,
) -> None:
	"""Persist the latest run timestamp and optional successful result in SQLite."""
	db_conn = connect(db_path)
	try:
		set_speedtest_last_run_at(db_conn)
		if result is not None:
			set_speedtest_last_result(db_conn, result)
	finally:
		close_connection(db_conn)


def _clear_speedtest_results_sync(db_path: Path) -> None:
	"""Remove the stored last results of the master and all nodes from SQLite."""
	db_conn = connect(db_path)
	try:
		clear_speedtest_last_results(db_conn)
	finally:
		close_connection(db_conn)


async def _persist_speedtest_state(
	db_path: Path,
	*,
	result: dict[str, Any] | None = None,
):
	"""Persist the latest run timestamp and optional successful result in SQLite."""
	# This is a write: unlike _run_in_threadpool_with_timeout's read-only
	# contract, an abandoned deadline here would report failure while the
	# worker thread keeps running and commits moments later — a false
	# negative, not a safe abort. Await the threadpool call directly instead.
	try:
		await run_in_threadpool(_persist_speedtest_state_sync, db_path, result)
	except Exception as exc:
		_log.warning("SPEEDTEST_STATE_DB_WRITE_FAILED: %s", exc)


def _update_speedtest_retention_sync(conn: sqlite3.Connection, days: int) -> int:
	"""Persist the retention period using the request-scoped SQLite connection."""
	with transaction(conn, immediate=True):
		set_speedtest_retention_days(conn, days)
		return get_speedtest_retention_days(conn)


def _get_latest_speedtest_result_sync(
	tsdb_dir: Path,
	conn: sqlite3.Connection,
) -> dict[str, Any] | None:
	"""Return the latest recorded speedtest result from TSDB, falling back to SQLite."""
	try:
		points = tsdb.query_latest(
			tsdb_dir,
			peer_key=SPEEDTEST_TSDB_KEY,
			metric=SPEEDTEST_TSDB_METRIC,
			count=SPEEDTEST_LATEST_SCAN_LIMIT,
		)
	except (OSError, ValueError) as exc:
		_log.warning("Failed to read latest speedtest result from TSDB: %s", exc)
		points = []

	# The TSDB series is shared with the nodes; this is the master's own result.
	point = next((p for p in reversed(points) if _matches_node_filter(p.value, None)), None)
	if point is not None:
		data = dict(point.value) if isinstance(point.value, dict) else {}
		data["ts"] = point.ts.isoformat()
		return data

	return get_speedtest_last_result(conn)


def _matches_node_filter(val: Any, node_id: str | None) -> bool:
	"""Return whether a speedtest TSDB value matches the requested node filter."""
	if not isinstance(val, dict):
		return False
	pt_node_id = val.get("node_id")
	if node_id is None or node_id == "":
		# Master only (no node_id in record)
		return pt_node_id is None
	if node_id.lower() == "all":
		# All remote nodes — explicitly exclude master
		return pt_node_id is not None
	# Specific node
	return pt_node_id == node_id


@router.get("/speedtest/settings")
async def get_speedtest_settings(
	request: Request,
	user: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Get speedtest configuration."""
	cfg = get_config(request)
	try:
		last_result = await _run_in_threadpool_with_timeout(
			SPEEDTEST_SQLITE_TIMEOUT_SECONDS,
			_get_latest_speedtest_result_sync,
			cfg.tsdb_dir,
			conn,
		)
	except TimeoutError:
		_log.warning("SPEEDTEST_SETTINGS_READ_TIMEOUT")
		raise HTTPException(status_code=504, detail="Timed out reading speedtest settings") from None
	active_stream_id = None
	if coerce_db_bool(user["is_admin"]):
		# The stream endpoint is admin-only, so only admins are pointed at a running test.
		sessions = _get_speedtest_stream_sessions(request)
		_prune_speedtest_stream_sessions(sessions)
		running = [s for s in sessions.values() if s.finished_at is None]
		if running:
			active_stream_id = max(running, key=lambda s: s.created_at).stream_id
	return ok_response(
		data={
			"enabled": get_speedtest_enabled(conn),
			"last_result": last_result,
			"active_stream_id": active_stream_id,
		}
	)


@router.patch("/speedtest/settings", dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))])
async def update_speedtest_settings(
	payload: SpeedtestSettingsPayload,
	_: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Update speedtest settings (admin only)."""
	try:
		# Mutation: awaited without a deadline so a 504 can never be returned
		# for a write that still commits afterwards. SQLite's own busy timeout
		# bounds this call.
		result = await run_in_threadpool(
			_update_speedtest_settings_sync,
			conn,
			payload.enabled,
		)
	except ValueError as exc:
		raise HTTPException(status_code=422, detail=str(exc)) from None
	except sqlite3.OperationalError, sqlite3.IntegrityError:
		_log.exception("SPEEDTEST_SETTINGS_UPDATE_FAILED")
		raise HTTPException(status_code=500, detail="Failed to persist speedtest settings") from None

	return ok_response(data=result)


async def _acquire_speedtest_lease(
	tsdb_dir: Path,
	*,
	cooldown_seconds: float = DEFAULT_SPEEDTEST_COOLDOWN_SECONDS,
	update_cooldown: bool = True,
) -> SpeedtestRunLease:
	"""Acquire the shared speedtest lease or raise the corresponding HTTP error."""
	try:
		return await acquire_speedtest_run_lease_async(
			tsdb_dir,
			cooldown_seconds=cooldown_seconds,
			update_cooldown=update_cooldown,
		)
	except SpeedtestBusyError:
		raise HTTPException(status_code=409, detail="Speed test already in progress") from None
	except SpeedtestCooldownError as exc:
		raise HTTPException(status_code=429, detail=str(exc)) from None


async def _store_speedtest_result(tsdb_dir: Path, result: dict[str, Any], *, at: datetime | None = None) -> bool:
	"""Persist a successful speedtest result to TSDB."""
	# Write, not read: see the note in _persist_speedtest_state. A bounded
	# deadline here could report "not stored" while the append still lands
	# afterwards, which is worse than just awaiting the write.
	try:
		await run_in_threadpool(
			tsdb.append_point,
			tsdb_dir,
			peer_key=SPEEDTEST_TSDB_KEY,
			metric=SPEEDTEST_TSDB_METRIC,
			value=result,
			at=at,
		)
		return True
	except Exception as exc:
		_log.warning("SPEEDTEST_TSDB_WRITE_FAILED: %s", exc)
		return False


async def _run_speedtest_core(
	cfg: Config,
	*,
	progress_callback: ProgressCallback | None = None,
	persist_last_run_on_failure: bool = True,
) -> tuple[dict[str, Any], bool]:
	"""Run the speedtest once while the caller holds the lease."""
	run_completed = False
	result: dict[str, Any] | None = None
	persisted_result: dict[str, Any] | None = None
	measured_at: datetime | None = None
	try:
		result = await asyncio.wait_for(
			run_speedtest(progress_callback=progress_callback, country_resolver=resolve_speedtest_server_country),
			timeout=SPEEDTEST_RUN_TIMEOUT_SECONDS,
		)
		run_completed = True
		if result.get("status") == "ok":
			measured_at = utcnow()
			result = {**result, "ts": measured_at.isoformat()}
			persisted_result = result
	except TimeoutError:
		_log.error("SPEEDTEST_TIMEOUT: test exceeded %ss", SPEEDTEST_RUN_TIMEOUT_SECONDS)
		raise HTTPException(status_code=504, detail="Speed test timed out") from None
	except Exception:
		_log.exception("SPEEDTEST_RUN_FAILED")
		raise HTTPException(status_code=500, detail="Speed test failed") from None
	finally:
		should_persist_last_run = persist_last_run_on_failure or run_completed
		if should_persist_last_run:
			await _persist_speedtest_state(cfg.db_path, result=persisted_result)

	stored = False
	if result is not None and result.get("status") == "ok":
		# The point's own timestamp is the TSDB's ts; the value stays without a duplicate.
		stored = await _store_speedtest_result(cfg.tsdb_dir, {k: v for k, v in result.items() if k != "ts"}, at=measured_at)

	return result or {"status": "error", "reason": "Invalid result type"}, stored


@router.post("/speedtest/run", dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))])
async def trigger_speedtest(
	request: Request,
	_: sqlite3.Row = Depends(require_admin),
):
	"""Start an immediate speed test and return an SSE stream handle."""
	# Note: We don't check get_speedtest_enabled() here because that setting
	# controls the *scheduler* only. Manual admin-triggered tests should always work.
	cfg = get_config(request)
	sessions = _get_speedtest_stream_sessions(request)
	_prune_speedtest_stream_sessions(sessions)
	lease = await _acquire_speedtest_lease(cfg.tsdb_dir)
	session = _SpeedtestStreamSession(stream_id=uuid4().hex, created_at=utcnow())
	sessions[session.stream_id] = session
	session.task = asyncio.create_task(
		_run_speedtest_stream_session(session, cfg, lease),
		name=f"speedtest-stream-{session.stream_id}",
	)
	return ok_response(data={"stream_id": session.stream_id})


@router.get("/speedtest/run/stream/{stream_id}", dependencies=[Depends(rate_limit(RATE_LIMIT_UI_HEAVY))])
async def trigger_speedtest_stream(
	stream_id: str,
	request: Request,
	_: sqlite3.Row = Depends(require_admin),
):
	"""Stream progress for an already-started speed test via Server-Sent Events.

	Returns a stream of SSE events with progress updates:
	- event: progress (phase updates)
	- event: result (final result)
	- event: error (on failure)

	Each progress event contains: phase, progress (0-1), message, detail (optional)
	"""
	sessions = _get_speedtest_stream_sessions(request)
	_prune_speedtest_stream_sessions(sessions)
	session = sessions.get(stream_id)
	if session is None:
		raise HTTPException(status_code=404, detail="Speed test stream not found")

	return StreamingResponse(
		_stream_speedtest_session(request, session),
		media_type="text/event-stream",
		headers={
			"Cache-Control": "no-cache",
			"Connection": "keep-alive",
			"Content-Type": "text/event-stream; charset=utf-8",
			"X-Accel-Buffering": "no",  # Disable nginx buffering
		},
	)


@router.get("/speedtest/history", dependencies=[Depends(rate_limit(RATE_LIMIT_UI_HEAVY))])
async def get_speedtest_history(
	request: Request,
	range_key: str | None = Query(None, pattern=_RANGE_KEY_PATTERN),
	limit: int = Query(SPEEDTEST_HISTORY_DEFAULT_LIMIT, ge=1, le=SPEEDTEST_HISTORY_MAX_LIMIT),
	node_id: str | None = Query(None, max_length=64, description="Filter by node ID (null=master only, 'all'=all remote nodes)"),
	_: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Get speedtest history data for charting.

	Args:
		request: Incoming request (used to resolve the app config)
		range_key: Time range preset (6h, 24h, 7d, 30d, 90d, 180d, y1)
		limit: Maximum number of points to return
		node_id: Filter results — null or empty = master only, 'all' = all remote nodes (master excluded), otherwise specific node
		conn: Open SQLite connection (injected)

	Returns:
		List of speedtest results with timestamps
	"""
	cfg = get_config(request)

	# Use range_key if provided, otherwise fall back to retention_days
	if range_key:
		hours = SPEEDTEST_RANGE_TO_HOURS[range_key]
		since = utcnow() - timedelta(hours=hours)
	else:
		retention_days = get_speedtest_retention_days(conn)
		since = utcnow() - timedelta(days=retention_days)

	# filter_fn runs before the TSDB limit, so node results cannot push master
	# results out of the window; limit + 1 below detects truncation.
	try:
		points = await _run_in_threadpool_with_timeout(
			SPEEDTEST_TSDB_TIMEOUT_SECONDS,
			tsdb.query,
			cfg.tsdb_dir,
			peer_key=SPEEDTEST_TSDB_KEY,
			metric=SPEEDTEST_TSDB_METRIC,
			since=since,
			limit=limit + 1,  # one extra to detect truncation
			latest=True,
			filter_fn=lambda val: _matches_node_filter(val, node_id),
		)
	except TimeoutError:
		_log.warning("SPEEDTEST_HISTORY_READ_TIMEOUT")
		raise HTTPException(status_code=504, detail="Timed out reading speedtest history") from None

	# Truncate to actual limit and detect if more data exists
	truncated = len(points) > limit
	if truncated:
		points = points[-limit:]

	history = []
	for pt in points:
		# Shallow copy to avoid mutating original MetricPoint.value
		entry = dict(pt.value) if isinstance(pt.value, dict) else {}
		entry["ts"] = pt.ts.isoformat()
		history.append(entry)

	return ok_response(
		data={
			"history": history,
			"limit": limit,
			"truncated": truncated,
		}
	)


@router.get("/speedtest/nodes")
async def get_speedtest_nodes(
	request: Request,
	_: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Get list of nodes with their most recent speedtest result.

	Returns:
		- List of nodes with their last speedtest metrics for the filter dropdown and badges
	"""
	cfg = get_config(request)

	try:
		nodes = await _run_in_threadpool_with_timeout(
			SPEEDTEST_SQLITE_TIMEOUT_SECONDS,
			get_all_nodes,
			conn,
		)
		node_ids = {str(n["id"]) for n in nodes}
		last_results_by_node = await _run_in_threadpool_with_timeout(
			SPEEDTEST_SQLITE_TIMEOUT_SECONDS,
			get_node_speedtest_last_results,
			conn,
			node_ids,
		)
		master_last = await _run_in_threadpool_with_timeout(
			SPEEDTEST_SQLITE_TIMEOUT_SECONDS,
			get_speedtest_last_result,
			conn,
		)
	except TimeoutError:
		_log.warning("SPEEDTEST_NODES_READ_TIMEOUT")
		raise HTTPException(status_code=504, detail="Timed out reading speedtest nodes") from None
	latest_by_node: dict[str | None, dict[str, Any]] = {}
	uncovered_ids = node_ids.difference(last_results_by_node)
	if master_last is None or uncovered_ids:
		since = utcnow() - timedelta(days=90)
		try:
			points = await _run_in_threadpool_with_timeout(
				SPEEDTEST_TSDB_TIMEOUT_SECONDS,
				tsdb.query,
				cfg.tsdb_dir,
				peer_key=SPEEDTEST_TSDB_KEY,
				metric=SPEEDTEST_TSDB_METRIC,
				since=since,
				limit=SPEEDTEST_TSDB_FETCH_CAP,
				latest=True,
			)
		except TimeoutError:
			_log.warning("SPEEDTEST_NODES_TSDB_TIMEOUT")
			raise HTTPException(status_code=504, detail="Timed out reading speedtest nodes") from None
		latest_by_node = build_latest_by_node(points)

	# Build result list, starting with master
	result = []

	if master_last is None:
		master_last = latest_by_node.get(None)
	result.append(
		{
			"node_id": None,
			"name": "Master",
			"status": "online",
			"last_speedtest": master_last,
		}
	)

	for n in nodes:
		node_id = str(n["id"])
		node_last = last_results_by_node.get(node_id)
		if node_last is None:
			node_last = latest_by_node.get(node_id)
		result.append(
			{
				"node_id": n["id"],
				"name": n["name"],
				"status": n["status"],
				"last_speedtest": node_last,
			}
		)

	return ok_response(data={"nodes": result})


class SpeedtestRetentionPayload(BaseModel):
	"""Payload for updating speedtest retention settings."""

	retention_days: int

	@field_validator("retention_days")
	@classmethod
	def validate_retention_days(cls, v: int) -> int:
		if v not in SPEEDTEST_RETENTION_OPTIONS:
			raise ValueError(f"Invalid retention_days. Allowed: {list(SPEEDTEST_RETENTION_OPTIONS)}")
		return v


@router.get("/speedtest/storage")
async def get_speedtest_storage_stats(
	request: Request,
	_: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Get speedtest storage statistics."""
	cfg = get_config(request)
	try:
		stats = await _run_in_threadpool_with_timeout(
			SPEEDTEST_TSDB_TIMEOUT_SECONDS,
			tsdb.get_synthetic_storage_stats,
			cfg.tsdb_dir,
			SPEEDTEST_TSDB_KEY,
		)
	except TimeoutError:
		_log.warning("SPEEDTEST_STORAGE_STATS_TIMEOUT")
		raise HTTPException(status_code=504, detail="Timed out reading speedtest storage stats") from None

	return ok_response(
		data={
			**stats,
			"retention_days": get_speedtest_retention_days(conn),
			"retention_options": list(SPEEDTEST_RETENTION_OPTIONS),
		}
	)


@router.patch("/speedtest/storage/retention", dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))])
async def update_speedtest_retention(
	payload: SpeedtestRetentionPayload,
	_: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Update speedtest data retention period (admin only)."""
	days = payload.retention_days
	try:
		# Mutation: awaited without a deadline, see update_speedtest_settings.
		result_days = await run_in_threadpool(
			_update_speedtest_retention_sync,
			conn,
			days,
		)
	except sqlite3.OperationalError:
		_log.exception("SPEEDTEST_RETENTION_UPDATE_FAILED")
		raise HTTPException(status_code=500, detail="Failed to persist speedtest retention") from None
	return ok_response(
		data={
			"retention_days": result_days,
		}
	)


@router.delete("/speedtest/storage", dependencies=[Depends(rate_limit(RATE_LIMIT_CRITICAL))])
async def purge_speedtest_data(
	request: Request,
	_: sqlite3.Row = Depends(require_admin),
):
	"""Delete all speedtest data (admin only)."""
	cfg = get_config(request)
	lease = await _acquire_speedtest_lease(
		cfg.tsdb_dir,
		cooldown_seconds=0.0,
		update_cooldown=False,
	)

	async with lease:
		try:
			# Awaited without a deadline on purpose: the timeout only abandons
			# the await, it cannot cancel the thread. Returning 504 here would
			# release the speedtest lease while the deletion is still running.
			deleted_bytes = await run_in_threadpool(
				tsdb.purge_synthetic_data,
				cfg.tsdb_dir,
				SPEEDTEST_TSDB_KEY,
				force=True,
			)
		except OSError as exc:
			_log.warning("Failed to delete speedtest data: %s", exc)
			raise HTTPException(status_code=500, detail="Failed to delete speedtest data") from None

		try:
			await run_in_threadpool(_clear_speedtest_results_sync, cfg.db_path)
		except sqlite3.Error as exc:
			_log.warning("Failed to clear stored speedtest results: %s", exc)
			raise HTTPException(status_code=500, detail="Failed to delete speedtest data") from None

	return ok_response(message=f"Speedtest data deleted ({deleted_bytes} bytes)")
