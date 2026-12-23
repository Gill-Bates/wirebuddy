#!/usr/bin/env python3
#
# app/tasks/maintenance.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Periodic maintenance tasks for database health and cleanup."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from gillbates_sqlite_toolkit import check_connection, connect

from ..utils.config import get_config

_log = logging.getLogger(__name__)

__all__ = [
	"cleanup_acked_node_commands",
	"cleanup_expired_passkey_challenges",
	"cleanup_login_attempts",
	"cleanup_stale_sessions",
	"sqlite_integrity_check",
	"sqlite_maintenance",
]

# SQLite busy timeout of the maintenance connections in milliseconds
_SQLITE_BUSY_TIMEOUT_MS = 10_000
# Rows per delete batch, so a large backlog never holds one long write lock.
_CLEANUP_BATCH_SIZE = 1000


def _ensure_db_exists(label: str) -> str | None:
	"""Return the db_path if the database exists, else log a warning."""
	cfg = get_config()
	db_path = str(cfg.db_path)
	if not Path(db_path).exists():
		_log.warning("MAINTENANCE %s: SQLite database not found at %s", label, db_path)
		return None
	return db_path


def _open(db_path: str) -> sqlite3.Connection:
	"""Open an autocommit maintenance connection; "warn" keeps databases with looser modes working, as before."""
	return connect(db_path, busy_timeout_ms=_SQLITE_BUSY_TIMEOUT_MS, journal_mode=None, foreign_keys=False, path_policy="warn")


def _delete_in_batches(db_path: str, sql: str, params: tuple[object, ...], batch_size: int) -> int:
	"""Run a batched DELETE (``sql`` takes ``params`` plus the batch size) until a short batch."""
	total_deleted = 0
	with closing(_open(db_path)) as db:
		while True:
			deleted = db.execute(sql, (*params, batch_size)).rowcount
			total_deleted += deleted
			if deleted < batch_size:
				return total_deleted


def _sqlite_maintenance_sync(db_path: str) -> None:
	with closing(_open(db_path)) as db:
		# RESTART is less aggressive than TRUNCATE and lets concurrent readers continue from the old WAL file.
		checkpoint = db.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()
		if checkpoint is not None:
			busy, log_frames, checkpointed_frames = checkpoint
			if busy:
				_log.warning(
					"MAINTENANCE SQLite checkpoint incomplete busy=%s log_frames=%s checkpointed_frames=%s",
					busy,
					log_frames,
					checkpointed_frames,
				)
		db.execute("ANALYZE")
		db.execute("PRAGMA optimize")


async def sqlite_maintenance() -> None:
	"""Periodic SQLite maintenance: WAL checkpoint, analyze, optimize."""
	db_path = _ensure_db_exists("maintenance")
	if db_path is None:
		return
	try:
		await asyncio.to_thread(_sqlite_maintenance_sync, db_path)
		_log.info("MAINTENANCE SQLite maintenance completed (RESTART checkpoint)")
	except Exception:
		_log.exception("MAINTENANCE SQLite maintenance failed")
		raise


def _sqlite_integrity_check_sync(db_path: str) -> tuple[str, ...]:
	with closing(_open(db_path)) as db:
		return check_connection(db, max_errors=1).integrity_errors


async def sqlite_integrity_check() -> None:
	"""Weekly integrity check."""
	db_path = _ensure_db_exists("integrity_check")
	if db_path is None:
		return
	try:
		errors = await asyncio.to_thread(_sqlite_integrity_check_sync, db_path)
		if errors:
			_log.critical("MAINTENANCE SQLite integrity check FAILED: %s", errors[0])
			raise RuntimeError(f"SQLite integrity check failed: {errors[0]}")
		_log.info("MAINTENANCE SQLite integrity check passed")
	except Exception:
		_log.exception("MAINTENANCE SQLite integrity check error")
		raise


def _cleanup_stale_sessions_sync(db_path: str, now_iso: str) -> int:
	with closing(_open(db_path)) as db:
		return db.execute("DELETE FROM auth_tokens WHERE expires_at < ?", (now_iso,)).rowcount


async def cleanup_stale_sessions() -> None:
	"""Remove expired auth tokens from SQLite."""
	db_path = _ensure_db_exists("session_cleanup")
	if db_path is None:
		return
	try:
		now_iso = datetime.now(UTC).isoformat()
		deleted = await asyncio.to_thread(_cleanup_stale_sessions_sync, db_path, now_iso)
		if deleted > 0:
			_log.info("MAINTENANCE cleaned up %d expired auth tokens", deleted)
	except Exception:
		_log.exception("MAINTENANCE auth token cleanup failed")
		raise


async def cleanup_expired_passkey_challenges() -> None:
	"""Remove expired WebAuthn challenge rows from SQLite.

	consume_challenge() only deletes a challenge that is still valid and really
	used, so every expired or browser-abandoned one stays behind. The
	unauthenticated /api/passkeys/login/start endpoint mints one per call, which
	makes this table the only auth-adjacent one that grows without a bound.

	Note: passkey_challenges.expires_at holds a float unix timestamp written by
	time.time() (see app/db/sqlite_passkeys.py), not the ISO-8601 text the other
	cleanup tasks in this module compare against.
	"""
	db_path = _ensure_db_exists("passkey_challenge_cleanup")
	if db_path is None:
		return
	cutoff = time.time()
	try:
		total_deleted = await asyncio.to_thread(
			_delete_in_batches,
			db_path,
			"""
			DELETE FROM passkey_challenges
			WHERE challenge IN (
				SELECT challenge FROM passkey_challenges
				WHERE expires_at <= ?
				LIMIT ?
			)
			""",
			(cutoff,),
			_CLEANUP_BATCH_SIZE,
		)
		if total_deleted > 0:
			_log.info("MAINTENANCE cleaned up %d expired passkey challenges", total_deleted)
	except Exception:
		_log.exception("MAINTENANCE passkey challenge cleanup failed")
		raise


async def cleanup_login_attempts() -> None:
	"""Remove stale login-attempt lockout rows from SQLite.

	Distributed or rotating-IP login attempts each get their own row (see
	sqlite_auth._build_attempt_keys); a row is only cleared on a successful
	login for that exact key, so failed attempts against IPs/usernames that
	never succeed would otherwise accumulate forever. Batched deletes avoid
	holding a long write lock on a large backlog. Two days safely exceeds
	every lockout policy's max window (longest is 24h).
	"""
	db_path = _ensure_db_exists("login_attempts_cleanup")
	if db_path is None:
		return
	cutoff_iso = (datetime.now(UTC) - timedelta(days=2)).isoformat()
	try:
		total_deleted = await asyncio.to_thread(
			_delete_in_batches,
			db_path,
			"""
			DELETE FROM login_attempts
			WHERE id IN (
				SELECT id FROM login_attempts
				WHERE last_attempt_at < ?
				LIMIT ?
			)
			""",
			(cutoff_iso,),
			_CLEANUP_BATCH_SIZE,
		)
		if total_deleted > 0:
			_log.info("MAINTENANCE cleaned up %d stale login-attempt rows", total_deleted)
	except Exception:
		_log.exception("MAINTENANCE login attempt cleanup failed")
		raise


async def cleanup_acked_node_commands() -> None:
	"""Remove old acknowledged rows from the durable node_commands queue.

	Every config/restart/speedtest/removed command sent to any node is kept
	until explicitly pruned; nothing else ever deletes acked rows.
	"""
	db_path = _ensure_db_exists("node_commands_cleanup")
	if db_path is None:
		return
	cutoff_iso = (datetime.now(UTC) - timedelta(days=30)).isoformat()
	try:
		total_deleted = await asyncio.to_thread(
			_delete_in_batches,
			db_path,
			"""
			DELETE FROM node_commands
			WHERE id IN (
				SELECT id FROM node_commands
				WHERE acked_at IS NOT NULL AND acked_at < ?
				LIMIT ?
			)
			""",
			(cutoff_iso,),
			_CLEANUP_BATCH_SIZE,
		)
		if total_deleted > 0:
			_log.info("MAINTENANCE cleaned up %d acknowledged node commands", total_deleted)
	except Exception:
		_log.exception("MAINTENANCE node command cleanup failed")
		raise
