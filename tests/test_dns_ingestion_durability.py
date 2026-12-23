#!/usr/bin/env python3
#
# tests/test_dns_ingestion_durability.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""DNS ingestion stays consistent across partial write failures.

Covers two durability fixes:
  P2.1 - The per-minute TSDB counts hold one point per minute and series (the
         last write wins), so every flush rewrites the full count of a bucket.
         A failed write keeps the bucket for a retry that adds nothing twice,
         and a bucket first seen after a restart builds on the stored value.
  Offset writer - a forced offset save that fails is surfaced to the caller
         instead of being swallowed, so the writer retries instead of advancing
         past data whose durable offset was never written.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app.db import tsdb
from app.dns import ingestion_writer
from app.dns.ingestion_tailer import OffsetTracker
from app.dns.ingestion_writer import DNS_SERIES_BLOCKED, DNS_SERIES_TOTAL, DnsTsdbWriter

_MINUTE = datetime.now(UTC).replace(second=0, microsecond=0)
_BUCKET = _MINUTE.strftime("%Y-%m-%dT%H:%M")
_OLD_BUCKET = (_MINUTE - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M")


def _make_writer(tmp_path) -> DnsTsdbWriter:
	tsdb_dir = tmp_path / "metrics"
	tsdb_dir.mkdir(mode=0o700)
	tsdb.open_all(tsdb_dir)
	tracker = OffsetTracker(tmp_path / "offset.json")
	return DnsTsdbWriter(
		dns_dir=tmp_path / "dns",
		blocked_domains_func=set,
		retention_days_func=lambda: 7,
		offset_tracker=tracker,
		stop_event=asyncio.Event(),
		tsdb_dir=tsdb_dir,
	)


@pytest.fixture(autouse=True)
def _close_stores():
	yield
	tsdb.close_all()


def _stored(tsdb_dir, name: str) -> list[float]:
	points = tsdb.read_points(tsdb_dir, tsdb.Store.DNS, name, _MINUTE - timedelta(hours=1), _MINUTE + timedelta(hours=1))
	return [p.value for p in points]


def _bucket(total: int, blocked: int) -> dict:
	return {"total": total, "blocked": blocked, "seeded": False, "dirty": True}


def test_aggregate_flush_writes_both_series(tmp_path):
	writer = _make_writer(tmp_path)
	writer._minute_buckets = {_BUCKET: _bucket(5, 2)}
	writer._flush_tsdb_aggregates()
	assert _stored(writer._tsdb_dir, DNS_SERIES_TOTAL) == [5.0]
	assert _stored(writer._tsdb_dir, DNS_SERIES_BLOCKED) == [2.0]
	assert writer._minute_buckets[_BUCKET]["dirty"] is False


def test_repeated_flushes_of_one_minute_keep_the_full_count(tmp_path):
	writer = _make_writer(tmp_path)
	writer._minute_buckets = {_BUCKET: _bucket(3, 1)}
	writer._flush_tsdb_aggregates()
	bucket = writer._minute_buckets[_BUCKET]
	bucket["total"] += 4
	bucket["dirty"] = True
	writer._flush_tsdb_aggregates()
	assert _stored(writer._tsdb_dir, DNS_SERIES_TOTAL) == [7.0]
	assert _stored(writer._tsdb_dir, DNS_SERIES_BLOCKED) == [1.0]


def test_failed_write_is_retried_without_double_counting(tmp_path, monkeypatch):
	writer = _make_writer(tmp_path)
	writer._minute_buckets = {_BUCKET: _bucket(5, 2)}
	real_write = tsdb.write_many

	def _fail(*args, **kwargs):
		raise tsdb.StoreBusyError("simulated busy store")

	monkeypatch.setattr(ingestion_writer.tsdb, "write_many", _fail)
	with pytest.raises(tsdb.StoreBusyError):
		writer._flush_tsdb_aggregates()
	assert writer._minute_buckets[_BUCKET]["dirty"] is True
	assert _stored(writer._tsdb_dir, DNS_SERIES_TOTAL) == []

	monkeypatch.setattr(ingestion_writer.tsdb, "write_many", real_write)
	writer._flush_tsdb_aggregates()
	assert _stored(writer._tsdb_dir, DNS_SERIES_TOTAL) == [5.0]
	assert _stored(writer._tsdb_dir, DNS_SERIES_BLOCKED) == [2.0]


def test_new_bucket_builds_on_the_stored_value_after_a_restart(tmp_path):
	first = _make_writer(tmp_path)
	first._minute_buckets = {_BUCKET: _bucket(5, 2)}
	first._flush_tsdb_aggregates()
	restarted = DnsTsdbWriter(
		dns_dir=tmp_path / "dns",
		blocked_domains_func=set,
		retention_days_func=lambda: 7,
		offset_tracker=OffsetTracker(tmp_path / "offset2.json"),
		stop_event=asyncio.Event(),
		tsdb_dir=first._tsdb_dir,
	)
	restarted._minute_buckets = {_BUCKET: _bucket(3, 0)}
	restarted._flush_tsdb_aggregates()
	assert _stored(first._tsdb_dir, DNS_SERIES_TOTAL) == [8.0]
	assert _stored(first._tsdb_dir, DNS_SERIES_BLOCKED) == [2.0]


def test_old_clean_buckets_are_evicted_from_memory(tmp_path):
	writer = _make_writer(tmp_path)
	writer._minute_buckets = {_OLD_BUCKET: _bucket(1, 0)}
	writer._flush_tsdb_aggregates()
	assert writer._minute_buckets == {}


def test_unparseable_bucket_is_dropped_not_retained(tmp_path):
	writer = _make_writer(tmp_path)
	writer._minute_buckets = {"not-a-timestamp": _bucket(3, 1)}
	writer._flush_tsdb_aggregates()
	assert writer._minute_buckets == {}


def test_save_if_needed_reports_persist_failure(tmp_path, monkeypatch):
	tracker = OffsetTracker(tmp_path / "offset.json")
	tracker.commit(inode=1, offset=100)

	def _boom(*args, **kwargs):
		raise OSError("disk full")

	# Force the atomic write to fail inside save_if_needed.
	monkeypatch.setattr("app.dns.ingestion_tailer.os.open", _boom)

	assert tracker.save_if_needed(force=True) is False


def test_save_if_needed_noop_returns_true(tmp_path):
	tracker = OffsetTracker(tmp_path / "offset.json")
	# Nothing committed → not dirty → no-op success.
	assert tracker.save_if_needed(force=True) is True


def test_tailer_drains_rotated_file_beyond_chunk_limit_before_switching(tmp_path, monkeypatch):
	import queue

	from app.dns import ingestion_tailer
	from app.dns.ingestion_tailer import UnboundLogTailer

	monkeypatch.setattr(ingestion_tailer, "CHUNK_LINE_LIMIT", 5)
	log = tmp_path / "queries.log"
	log.write_text("".join(f"old-{i}\n" for i in range(12)))
	tailer = UnboundLogTailer(log, OffsetTracker(tmp_path / "offset.json"), asyncio.Event())
	q: queue.Queue = queue.Queue()

	tailer._tail_once(q)  # first cycle reads 5 of 12 old lines
	log.rename(tmp_path / "queries.log.1")  # rotation while 7 old lines are still unread
	log.write_text("".join(f"new-{i}\n" for i in range(3)))
	for _ in range(6):
		tailer._tail_once(q)

	seen = []
	while not q.empty():
		seen.append(q.get_nowait().line.strip())
	assert seen == [f"old-{i}" for i in range(12)] + [f"new-{i}" for i in range(3)]


def _write_day(tmp_path, entries: list[dict]) -> None:
	import json

	queries_dir = tmp_path / "dns" / "queries"
	queries_dir.mkdir(parents=True)
	(queries_dir / "2099-01-01.jsonl").write_text("".join(json.dumps(e) + "\n" for e in entries))


def test_read_recent_queries_empty_or_invalid_client_filter_returns_nothing(tmp_path):
	_write_day(tmp_path, [{"ts": "2099-01-01T00:00:00+00:00", "client": "10.0.0.2", "domain": "a.example"}])
	dns_dir = tmp_path / "dns"
	assert len(ingestion_writer.read_recent_queries(dns_dir, 10)) == 1  # None = no filter
	assert ingestion_writer.read_recent_queries(dns_dir, 10, set()) == []
	assert ingestion_writer.read_recent_queries(dns_dir, 10, {"not-an-ip"}) == []
	assert len(ingestion_writer.read_recent_queries(dns_dir, 10, {"10.0.0.2"})) == 1


def test_read_recent_queries_fills_limit_despite_duplicate_event_ids(tmp_path):
	# Partly failed flushes may rewrite entries with the same _event_id.
	entries = [{"ts": "2099-01-01T00:00:00+00:00", "client": "10.0.0.2", "domain": f"d{i}.example", "_event_id": f"e{i}"} for i in range(6)]
	_write_day(tmp_path, entries + entries[3:])  # last 3 duplicated at the end
	result = ingestion_writer.read_recent_queries(tmp_path / "dns", 5)
	assert [q["_event_id"] for q in result] == ["e5", "e4", "e3", "e2", "e1"]
