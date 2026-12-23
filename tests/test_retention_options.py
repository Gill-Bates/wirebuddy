#!/usr/bin/env python3
#
# tests/test_retention_options.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Retention option sets: only DNS logs offer keep-nothing (P3.3).

The TSDB storage layer coerces any retention below 1 day up to 1
(MIN_RETENTION_DAYS), so offering 0 at the setting is dishonest: it would
silently become 1. TSDB and speedtest measurements therefore do not list 0, while
DNS-log retention legitimately supports 0 (keep-nothing).
"""

from __future__ import annotations

from app.db.sqlite_settings import (
	DEFAULT_SPEEDTEST_RETENTION_DAYS,
	DNS_LOG_RETENTION_OPTIONS,
	SPEEDTEST_RETENTION_OPTIONS,
	TSDB_RETENTION_OPTIONS,
	get_speedtest_retention_days,
	set_setting,
)


def test_tsdb_retention_excludes_keep_nothing():
	assert 0 not in TSDB_RETENTION_OPTIONS
	# The published long ranges stay available.
	assert TSDB_RETENTION_OPTIONS == (7, 30, 90, 180, 365)


def test_only_dns_retention_offers_keep_nothing():
	assert 0 in DNS_LOG_RETENTION_OPTIONS
	assert 0 not in SPEEDTEST_RETENTION_OPTIONS


def test_stored_keep_nothing_speedtest_retention_reads_as_default(conn):
	set_setting(conn, "speedtest_retention_days", "0")
	assert get_speedtest_retention_days(conn) == DEFAULT_SPEEDTEST_RETENTION_DAYS


# --- Scheduled TSDB cleanup keeps speedtest history (finding 26) ---------------


def _prepare_cleanup(tmp_path):
	"""Return (lifespan_context, metrics_dir) with a schema DB."""
	from types import SimpleNamespace

	from app.db.sqlite_runtime import close_connection, connect
	from app.db.sqlite_schema import init_schema

	db_path = tmp_path / "wirebuddy.db"
	tsdb_dir = tmp_path / "metrics"
	tsdb_dir.mkdir(mode=0o700)
	conn = connect(db_path)
	try:
		init_schema(conn)
	finally:
		close_connection(conn)
	cfg = SimpleNamespace(db_path=db_path, tsdb_dir=tsdb_dir, dns_dir=tmp_path / "dns")
	return SimpleNamespace(cfg=cfg), tsdb_dir


_SEEDED = {"speedtest": "speedtest/master/rtt_ms", "geo": "geo/DE/rx"}


def _seed_old_points(tsdb_dir):
	from datetime import timedelta

	from app.db import tsdb
	from app.utils.time import utcnow

	old = utcnow() - timedelta(days=30)
	tsdb.write_points(tsdb_dir, tsdb.Store.SPEEDTEST, _SEEDED["speedtest"], [(old, 1)])
	tsdb.write_points(tsdb_dir, tsdb.Store.METRICS, _SEEDED["geo"], [(old, 1)])


def _count(tsdb_dir, store, name):
	from datetime import timedelta

	from app.db import tsdb
	from app.utils.time import utcnow

	now = utcnow()
	return len(tsdb.read_points(tsdb_dir, store, name, now - timedelta(days=400), now))


def test_retention_cleanup_keeps_speedtest_history_at_7_days_general_retention(tmp_path):
	import asyncio

	from app.db import tsdb
	from app.tasks import scheduled

	ctx, tsdb_dir = _prepare_cleanup(tmp_path)
	try:
		_seed_old_points(tsdb_dir)
		assert _count(tsdb_dir, tsdb.Store.SPEEDTEST, _SEEDED["speedtest"]) == 1
		# Defaults: general TSDB 7 days, speedtest 365 days.
		asyncio.run(scheduled.maintain_tsdb(ctx))
		assert _count(tsdb_dir, tsdb.Store.SPEEDTEST, _SEEDED["speedtest"]) == 1
		assert _count(tsdb_dir, tsdb.Store.METRICS, _SEEDED["geo"]) == 0
	finally:
		tsdb.close_all(tsdb_dir)


def test_retention_cleanup_deletes_nothing_when_retention_read_fails(tmp_path, monkeypatch):
	import asyncio

	import pytest

	from app.db import tsdb
	from app.tasks import scheduled

	ctx, tsdb_dir = _prepare_cleanup(tmp_path)
	try:
		_seed_old_points(tsdb_dir)

		def _boom(_conn):
			raise RuntimeError("read failed")

		monkeypatch.setattr(tsdb, "get_tsdb_retention_days", _boom)
		with pytest.raises(RuntimeError, match="read failed"):
			asyncio.run(scheduled.maintain_tsdb(ctx))
		assert _count(tsdb_dir, tsdb.Store.SPEEDTEST, _SEEDED["speedtest"]) == 1
		assert _count(tsdb_dir, tsdb.Store.METRICS, _SEEDED["geo"]) == 1
	finally:
		tsdb.close_all(tsdb_dir)
