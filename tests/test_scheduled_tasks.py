#!/usr/bin/env python3
#
# tests/test_scheduled_tasks.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Contracts of the scheduled GeoIP update, the scheduled speedtest and the SQLite maintenance jobs."""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict
from types import SimpleNamespace

import gillbates_speedtest
import pytest

from app.db import sqlite_runtime as rt
from app.db.sqlite_schema import init_schema
from app.tasks import maintenance, scheduled
from app.utils import geoip


class _FakeLease:
	def __init__(self) -> None:
		self.success = False

	async def __aenter__(self):
		return self

	async def __aexit__(self, *_exc):
		return False

	def mark_success(self) -> None:
		self.success = True


class _Result(dict):
	confirmed = True


def _ctx(tmp_path):
	return SimpleNamespace(cfg=SimpleNamespace(tsdb_dir=tmp_path, db_path=tmp_path / "wb.db"))


@pytest.fixture(autouse=True)
def _reset_geoip_retry(monkeypatch):
	monkeypatch.setattr(scheduled, "_geoip_retry_pending", False)


# ---------------------------------------------------------------------------
# GeoIP update
# ---------------------------------------------------------------------------
def _run_geoip_update(monkeypatch, usable, confirmed, caplog):
	monkeypatch.setattr(geoip, "refresh_geoip_databases", lambda force=False: (usable, confirmed))
	opened = []
	monkeypatch.setattr(geoip, "eager_init", lambda: opened.append(True))
	with caplog.at_level(logging.INFO, logger=scheduled._log.name):
		asyncio.run(scheduled.update_geoip(SimpleNamespace()))
	return opened


def test_unchanged_valid_pair_is_not_an_error_and_keeps_the_weekly_interval(monkeypatch, caplog):
	opened = _run_geoip_update(monkeypatch, {"city": True, "asn": True}, True, caplog)
	assert opened == [True]
	assert [r.levelno for r in caplog.records] == [logging.INFO]
	assert scheduled.geoip_next_delay(604800.0) == 604800.0


def test_missing_database_is_warned_and_retried_early(monkeypatch, caplog):
	opened = _run_geoip_update(monkeypatch, {"city": False, "asn": False}, False, caplog)
	assert opened == []
	assert any(r.levelno == logging.WARNING and "incomplete" in r.getMessage() for r in caplog.records)
	assert scheduled.geoip_next_delay(604800.0) == scheduled._GEOIP_RETRY_SECONDS


def test_unconfirmed_but_usable_pair_warns_without_early_retry(monkeypatch, caplog):
	_run_geoip_update(monkeypatch, {"city": True, "asn": True}, False, caplog)
	assert any(r.levelno == logging.WARNING for r in caplog.records)
	assert scheduled.geoip_next_delay(604800.0) == 604800.0


def test_retry_flag_clears_after_a_complete_update(monkeypatch, caplog):
	_run_geoip_update(monkeypatch, {"city": True, "asn": False}, False, caplog)
	assert scheduled.geoip_next_delay(604800.0) == scheduled._GEOIP_RETRY_SECONDS
	_run_geoip_update(monkeypatch, {"city": True, "asn": True}, True, caplog)
	assert scheduled.geoip_next_delay(604800.0) == 604800.0


def test_geoip_exception_is_logged_and_retried_early(monkeypatch, caplog):
	def boom(force=False):
		raise OSError("disk")

	monkeypatch.setattr(geoip, "refresh_geoip_databases", boom)
	with caplog.at_level(logging.ERROR, logger=scheduled._log.name):
		asyncio.run(scheduled.update_geoip(SimpleNamespace()))
	assert any(r.levelno == logging.ERROR for r in caplog.records)
	assert scheduled.geoip_next_delay(604800.0) == scheduled._GEOIP_RETRY_SECONDS


def test_refresh_reports_usable_and_confirmed(monkeypatch):
	class _Db:
		def ensure(self, *, force=False):
			return _Result({"city": True, "asn": True})

	monkeypatch.setattr(geoip, "_get_db", _Db)
	assert geoip.refresh_geoip_databases() == ({"city": True, "asn": True}, True)


# ---------------------------------------------------------------------------
# Scheduled speedtest
# ---------------------------------------------------------------------------
def _patch_speedtest(monkeypatch, *, lease=None, acquire_error=None, run=None, append_error=None):
	lease = lease or _FakeLease()
	points: list[dict] = []
	persisted: list[dict | None] = []

	async def acquire(*_args, **_kwargs):
		if acquire_error is not None:
			raise acquire_error
		return lease

	async def default_run(**_kwargs):
		return {"status": "ok", "download_mbit": 10.0, "upload_mbit": 5.0}

	def write_result(_dir, _source, value, _at):
		if append_error is not None:
			raise append_error
		points.append(value)

	monkeypatch.setattr(gillbates_speedtest, "acquire_speedtest_run_lease_async", acquire)
	monkeypatch.setattr(gillbates_speedtest, "run_speedtest", run or default_run)
	monkeypatch.setattr(scheduled.speedtest_series, "write_result", write_result)
	monkeypatch.setattr(scheduled, "_persist_last_run_to_db", lambda _db, result=None: persisted.append(result))
	return lease, points, persisted


def test_scheduled_speedtest_success_persists_point_and_marks_lease(monkeypatch, tmp_path):
	lease, points, persisted = _patch_speedtest(monkeypatch)
	asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))
	assert lease.success
	assert [p["status"] for p in points] == ["ok"]
	assert [r["status"] for r in persisted] == ["ok"]
	assert persisted[0]["ts"]


def test_scheduled_speedtest_busy_lease_is_skipped_quietly(monkeypatch, tmp_path, caplog):
	_patch_speedtest(monkeypatch, acquire_error=gillbates_speedtest.SpeedtestBusyError("busy"))
	with caplog.at_level(logging.INFO, logger=scheduled._log.name):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))
	assert [r.levelno for r in caplog.records] == [logging.INFO]


@pytest.mark.parametrize("error", [RuntimeError("lease"), OSError("disk")])
def test_scheduled_speedtest_errors_before_the_run_are_logged_not_raised(monkeypatch, tmp_path, caplog, error):
	_patch_speedtest(monkeypatch, acquire_error=error)
	with caplog.at_level(logging.ERROR, logger=scheduled._log.name):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))
	assert any(r.levelno == logging.ERROR and r.exc_info for r in caplog.records)


def test_scheduled_speedtest_error_after_the_run_is_logged_not_raised(monkeypatch, tmp_path, caplog):
	_patch_speedtest(monkeypatch, append_error=OSError("tsdb full"))
	with caplog.at_level(logging.ERROR, logger=scheduled._log.name):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))
	assert any(r.levelno == logging.ERROR and r.exc_info for r in caplog.records)


def test_scheduled_speedtest_failed_run_is_logged_and_persisted(monkeypatch, tmp_path, caplog):
	async def failing_run(**_kwargs):
		raise ValueError("bad output")

	lease, points, persisted = _patch_speedtest(monkeypatch, run=failing_run)
	with caplog.at_level(logging.WARNING, logger=scheduled._log.name):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))
	assert not lease.success
	assert points == []
	assert persisted == [None]
	assert any("run failed" in r.getMessage() for r in caplog.records)


def test_scheduled_speedtest_does_not_swallow_cancellation(monkeypatch, tmp_path):
	async def cancelled_run(**_kwargs):
		raise asyncio.CancelledError

	_patch_speedtest(monkeypatch, run=cancelled_run)
	with pytest.raises(asyncio.CancelledError):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))


def test_scheduled_speedtest_does_not_swallow_cancellation_before_the_run(monkeypatch, tmp_path):
	_patch_speedtest(monkeypatch, acquire_error=asyncio.CancelledError())
	with pytest.raises(asyncio.CancelledError):
		asyncio.run(scheduled._execute_scheduled_speedtest_run(_ctx(tmp_path)))


# ---------------------------------------------------------------------------
# Peer last-seen persistence from the scheduled WireGuard dump
# ---------------------------------------------------------------------------
_PEER_KEY = "A" * 43 + "="


def _dump(handshake: int, endpoint: str) -> str:
	return f"wg0\tpriv\tpub\t51820\toff\nwg0\t{_PEER_KEY}\t(none)\t{endpoint}\t10.0.0.2/32\t{handshake}\t10\t20\toff\n"


def _run_sample(monkeypatch, tmp_path, stdout: str) -> None:
	async def _counters():
		return scheduled.parse_wg_dump_counters(stdout)

	monkeypatch.setattr(scheduled, "_get_wg_peer_counters", _counters)
	tsdb_dir = tmp_path / "metrics"
	tsdb_dir.mkdir(mode=0o700, exist_ok=True)
	ctx = SimpleNamespace(
		cfg=SimpleNamespace(tsdb_dir=tsdb_dir, db_path=tmp_path / "wb.db"),
		peer_connection_state=OrderedDict(),
	)
	try:
		asyncio.run(scheduled.sample_tsdb_metrics(ctx))
	finally:
		scheduled.tsdb.close_all(tsdb_dir)


def _stored_last_seen(db_path):
	from app.db.sqlite_runtime import db_call

	return db_call(
		db_path,
		lambda conn: tuple(conn.execute("SELECT last_handshake_at, last_client_ip FROM peers").fetchone()),
	)


def test_scheduled_dump_persists_newer_handshake_and_endpoint_ip(monkeypatch, tmp_path):
	import time

	from app.db.sqlite_runtime import db_call
	from app.db.sqlite_schema import init_schema

	db_path = tmp_path / "wb.db"
	db_call(db_path, init_schema)
	db_call(
		db_path,
		lambda conn: conn.execute(
			"INSERT INTO peers (public_key, allowed_ips, created_at, updated_at) VALUES (?, '0.0.0.0/0', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
			(_PEER_KEY,),
		).connection.commit(),
	)

	handshake = int(time.time()) - 60
	_run_sample(monkeypatch, tmp_path, _dump(handshake, "203.0.113.7:4000"))
	assert _stored_last_seen(db_path) == (handshake, "203.0.113.7")

	# A dump without a handshake leaves the stored values unchanged.
	_run_sample(monkeypatch, tmp_path, _dump(0, "198.51.100.1:5000"))
	assert _stored_last_seen(db_path) == (handshake, "203.0.113.7")


def _maintenance_db(monkeypatch, tmp_path):
	db_path = tmp_path / "wirebuddy.db"
	conn = rt.connect(db_path)
	try:
		init_schema(conn)
	finally:
		rt.close_connection(conn)
	monkeypatch.setattr(maintenance, "get_config", lambda: SimpleNamespace(db_path=db_path))
	return db_path


def test_login_attempt_cleanup_deletes_stale_rows_in_batches_and_keeps_fresh_ones(monkeypatch, tmp_path):
	db_path = _maintenance_db(monkeypatch, tmp_path)
	stale = "2000-01-01T00:00:00+00:00"
	fresh = "2999-01-01T00:00:00+00:00"
	rows = [(f"10.0.{i // 250}.{i % 250}", stale, stale) for i in range(maintenance._CLEANUP_BATCH_SIZE + 5)]
	rows.append(("192.0.2.1", fresh, fresh))
	conn = rt.connect(db_path)
	try:
		with conn:
			conn.executemany("INSERT INTO login_attempts (ip_address, last_attempt_at, created_at) VALUES (?, ?, ?)", rows)
	finally:
		rt.close_connection(conn)
	asyncio.run(maintenance.cleanup_login_attempts())
	conn = rt.connect(db_path)
	try:
		assert [r[0] for r in conn.execute("SELECT ip_address FROM login_attempts")] == ["192.0.2.1"]
	finally:
		rt.close_connection(conn)


def test_maintenance_and_integrity_check_run_on_a_healthy_database(monkeypatch, tmp_path):
	_maintenance_db(monkeypatch, tmp_path)
	asyncio.run(maintenance.sqlite_maintenance())
	asyncio.run(maintenance.sqlite_integrity_check())


def test_integrity_check_failure_raises(monkeypatch, tmp_path):
	db_path = _maintenance_db(monkeypatch, tmp_path)
	monkeypatch.setattr(maintenance, "_sqlite_integrity_check_sync", lambda _path: ("page 3 corrupt",))
	with pytest.raises(RuntimeError, match="page 3 corrupt"):
		asyncio.run(maintenance.sqlite_integrity_check())
	assert db_path.exists()


def test_maintenance_skips_a_missing_database(monkeypatch, tmp_path, caplog):
	monkeypatch.setattr(maintenance, "get_config", lambda: SimpleNamespace(db_path=tmp_path / "missing.db"))
	with caplog.at_level(logging.WARNING):
		asyncio.run(maintenance.cleanup_stale_sessions())
	assert "database not found" in caplog.text


def test_peer_sampler_writes_counters_and_handshake_to_the_metrics_store(monkeypatch, tmp_path):
	import time
	from datetime import timedelta

	from app.db import tsdb
	from app.db.sqlite_runtime import db_call
	from app.db.sqlite_schema import init_schema
	from app.utils.time import utcnow

	db_call(tmp_path / "wb.db", init_schema)
	handshake = int(time.time()) - 60
	_run_sample(monkeypatch, tmp_path, _dump(handshake, "203.0.113.7:4000"))
	tsdb_dir = tmp_path / "metrics"
	try:
		start, end = utcnow() - timedelta(minutes=5), utcnow() + timedelta(minutes=1)

		def read(metric):
			return tsdb.read_points(tsdb_dir, tsdb.Store.METRICS, tsdb.peer_series_name(_PEER_KEY, metric), start, end)

		assert [p.value for p in read("rx_bytes")] == [10.0]
		assert [p.value for p in read("tx_bytes")] == [20.0]
		assert [p.value for p in read("latest_handshake")] == [float(handshake)]
	finally:
		tsdb.close_all(tsdb_dir)
