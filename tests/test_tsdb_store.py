#!/usr/bin/env python3
#
# tests/test_tsdb_store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""TSDB facade over gillbates-tsdb-sqlite: lifecycle, writes, reads, maintenance, reset."""

from __future__ import annotations

import hashlib
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from gillbates_tsdb_sqlite import StoreBusyError, StoreOptions, open_store

from app.db import geo_series, tsdb
from app.db.tsdb import RetentionPlan, SeriesKind, Store
from app.utils.time import utcnow


@pytest.fixture
def metrics_dir(tmp_path: Path):
	path = tmp_path / "metrics"
	path.mkdir(mode=0o700)
	yield path
	tsdb.close_all(path)


def _tree_digest(root: Path) -> dict[str, str]:
	return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()}


def test_open_all_creates_private_store_files_and_leaves_old_jsonl_untouched(tmp_path: Path):
	metrics = tmp_path / "metrics"
	metrics.mkdir(mode=0o700)
	legacy = tmp_path / "tsdb" / "peers" / "peer_x"
	legacy.mkdir(parents=True)
	(legacy / "rx_bytes.jsonl").write_text('{"ts": "2026-01-01T00:00:00Z", "v": 1}\n')
	before = _tree_digest(tmp_path / "tsdb")

	tsdb.open_all(metrics)
	try:
		assert {p.name for p in metrics.glob("*.db")} == {f"{s.value}.db" for s in Store}
		assert all(p.stat().st_mode & 0o777 == 0o600 for p in metrics.glob("*.db"))
	finally:
		tsdb.close_all(metrics)
	assert _tree_digest(tmp_path / "tsdb") == before


def test_corrupt_store_is_quarantined_and_recreated(metrics_dir: Path):
	target = metrics_dir / "metrics.db"
	target.write_bytes(b"not a database" * 100)
	target.chmod(0o600)
	before = target.read_bytes()

	assert tsdb.open_all(metrics_dir) == [Store.METRICS]

	quarantined = list((metrics_dir.parent / "metrics-quarantine").iterdir())
	assert [path.read_bytes() for path in quarantined] == [before]
	assert tsdb.get_store(metrics_dir, Store.METRICS).verify().ok


def test_intact_store_with_other_structure_is_left_in_place(metrics_dir: Path):
	target = metrics_dir / "metrics.db"
	open_store(target, options=StoreOptions(chunk_window_us=tsdb.HOUR_US, rollup_widths_us=(tsdb.HOUR_US,))).close()
	before = target.read_bytes()

	assert tsdb.open_all(metrics_dir) == [Store.METRICS]

	assert target.read_bytes() == before
	assert not (metrics_dir.parent / "metrics-quarantine").exists()


def test_busy_store_is_not_treated_as_corrupt(metrics_dir: Path, monkeypatch: pytest.MonkeyPatch):
	def busy(*_args: object, **_kwargs: object) -> None:
		raise StoreBusyError("locked")

	monkeypatch.setattr(tsdb, "open_store", busy)
	with pytest.raises(StoreBusyError):
		tsdb.open_all(metrics_dir)
	assert not (metrics_dir.parent / "metrics-quarantine").exists()


def test_write_read_round_trip_last_write_wins(metrics_dir: Path):
	now = utcnow().replace(microsecond=0)
	name = tsdb.net_series_name("wg0", "rx")
	assert tsdb.write_points(metrics_dir, Store.NETWORK, name, [(now, 1), (now + timedelta(seconds=1), 2)]) == 2
	assert tsdb.write_points(metrics_dir, Store.NETWORK, name, [(now, 5)]) == 1

	points = tsdb.read_points(metrics_dir, Store.NETWORK, name, now - timedelta(minutes=1), now + timedelta(minutes=1))
	assert [(tsdb.from_us(p.ts), p.value) for p in points] == [(now, 5.0), (now + timedelta(seconds=1), 2.0)]


def test_invalid_values_are_dropped_not_raised(metrics_dir: Path):
	now = utcnow()
	points = [(now, float("nan")), (now, float("inf")), (now, True), (now, "x"), (now, None), (now + timedelta(seconds=1), 3)]
	assert tsdb.write_points(metrics_dir, Store.METRICS, "g/a", points) == 1
	with pytest.raises(ValueError, match="timezone-aware"):
		tsdb.write_points(metrics_dir, Store.METRICS, "g/a", [(now.replace(tzinfo=None), 1)])


def test_unknown_series_reads_empty_without_creating_it(metrics_dir: Path):
	now = utcnow()
	assert tsdb.read_points(metrics_dir, Store.DNS, "dns/none", now - timedelta(hours=1), now) == []
	assert tsdb.lookup_series_id(metrics_dir, Store.DNS, "dns/none") is None
	assert tsdb.list_series_ids(metrics_dir, Store.DNS) == {}


def test_peer_series_names_encode_base64_keys():
	key = "ab/c+" + "A" * 38 + "="
	name = tsdb.peer_series_name(key, "rx_bytes")
	assert name == "peer/ab_c-" + "A" * 38 + "=/rx_bytes"
	assert name.startswith(tsdb.peer_series_prefix(key))


def test_lookup_finds_counter_and_gauge_series_without_creating(metrics_dir: Path):
	tsdb.series_id(metrics_dir, Store.METRICS, "c", SeriesKind.COUNTER)
	tsdb.series_id(metrics_dir, Store.METRICS, "g", SeriesKind.GAUGE)
	tsdb.close_all(metrics_dir)
	assert tsdb.lookup_series_id(metrics_dir, Store.METRICS, "c") is not None
	assert tsdb.lookup_series_id(metrics_dir, Store.METRICS, "g") is not None
	assert tsdb.lookup_series_id(metrics_dir, Store.METRICS, "missing") is None


def test_series_kind_is_fixed_at_creation(metrics_dir: Path):
	tsdb.series_id(metrics_dir, Store.METRICS, "peer/k/rx_bytes", SeriesKind.COUNTER)
	with pytest.raises(tsdb.TsdbError):
		tsdb.series_id(metrics_dir, Store.METRICS, "peer/k/rx_bytes", SeriesKind.GAUGE)


@pytest.mark.parametrize("parts", [(), ("",), ("a/b",), ("a\x00",), ("x" * 256,)])
def test_series_name_rejects_unsafe_parts(parts: tuple[str, ...]):
	with pytest.raises(ValueError):
		tsdb.series_name(*parts)


def test_data_survives_close_and_reopen(metrics_dir: Path):
	now = utcnow().replace(microsecond=0)
	tsdb.write_points(metrics_dir, Store.SPEEDTEST, "speedtest/master/rtt_ms", [(now, 12.5)])
	stats = tsdb.close_all(metrics_dir)
	assert stats["stores"] == 1
	assert stats["errors"] == 0

	points = tsdb.read_points(metrics_dir, Store.SPEEDTEST, "speedtest/master/rtt_ms", now - timedelta(minutes=1), now + timedelta(minutes=1))
	assert [p.value for p in points] == [12.5]


def _old_and_new(metrics_dir: Path, store: Store, name: str):
	now = utcnow().replace(microsecond=0)
	old = now - timedelta(days=30)
	tsdb.write_points(metrics_dir, store, name, [(old, 1), (now, 2)])
	return old, now


def _count(metrics_dir: Path, store: Store, name: str) -> int:
	now = utcnow()
	return len(tsdb.read_points(metrics_dir, store, name, now - timedelta(days=400), now + timedelta(days=1)))


def test_maintain_applies_retention_per_store(metrics_dir: Path):
	_old_and_new(metrics_dir, Store.METRICS, "geo/DE/rx")
	_old_and_new(metrics_dir, Store.SPEEDTEST, "speedtest/master/rtt_ms")

	stats = tsdb.maintain(metrics_dir, RetentionPlan(metrics_days=7, network_days=7, speedtest_days=365, dns_days=7))

	assert stats["stores"] == len(Store)
	assert _count(metrics_dir, Store.METRICS, "geo/DE/rx") == 1
	assert _count(metrics_dir, Store.SPEEDTEST, "speedtest/master/rtt_ms") == 2


def test_writes_below_the_retention_floor_are_dropped_and_the_rest_kept(metrics_dir: Path):
	old, now = _old_and_new(metrics_dir, Store.METRICS, "geo/DE/rx")
	tsdb.maintain(metrics_dir, RetentionPlan(metrics_days=7, network_days=7, speedtest_days=7, dns_days=7))

	accepted = tsdb.write_points(metrics_dir, Store.METRICS, "geo/DE/rx", [(old, 9), (now + timedelta(seconds=5), 3)])

	assert accepted == 1
	assert _count(metrics_dir, Store.METRICS, "geo/DE/rx") == 2


def test_plan_never_prunes_below_one_day(metrics_dir: Path):
	assert RetentionPlan(0, 0, 0, 0).days_for(Store.DNS) == 1


def test_delete_series_prefix_and_reset(metrics_dir: Path):
	now = utcnow()
	for name in ("peer/a/rx_bytes", "peer/a/tx_bytes", "peer/b/rx_bytes"):
		tsdb.write_points(metrics_dir, Store.METRICS, name, [(now, 1)])
	tsdb.write_points(metrics_dir, Store.DNS, "dns/queries_total", [(now, 1)])

	assert tsdb.get_db_stats(metrics_dir)["peer_count"] == 2
	assert tsdb.delete_series_prefix(metrics_dir, Store.METRICS, "peer/a/") == 2
	assert set(tsdb.list_series_ids(metrics_dir, Store.METRICS)) == {"peer/b/rx_bytes"}

	with pytest.raises(RuntimeError, match="force"):
		tsdb.reset_all(metrics_dir)
	assert tsdb.reset_all(metrics_dir, force=True) == 2
	assert tsdb.list_series_ids(metrics_dir, Store.DNS) == {}
	# A deleted series is recreated cleanly, not served from a stale id cache.
	assert tsdb.write_points(metrics_dir, Store.DNS, "dns/queries_total", [(now, 4)]) == 1


def test_country_window_stays_readable_after_a_reset(metrics_dir: Path):
	now = utcnow()
	window = (now - timedelta(hours=1), now + timedelta(seconds=1))
	geo_series.write_sample(metrics_dir, {"DE": {"rx": 5, "tx": 1}}, {}, now)
	assert set(geo_series.read_window(metrics_dir, geo_series.GEO_PREFIX, *window, None)) == {"DE"}

	tsdb.reset_all(metrics_dir, force=True)

	assert geo_series.read_window(metrics_dir, geo_series.GEO_PREFIX, *window, None) == {}


def test_concurrent_writers_lose_no_points(metrics_dir: Path):
	now = utcnow().replace(microsecond=0)
	errors: list[BaseException] = []

	def worker(index: int) -> None:
		try:
			for step in range(20):
				tsdb.write_points(metrics_dir, Store.NETWORK, f"net/if{index}/rx", [(now + timedelta(seconds=step), step)])
		except BaseException as exc:
			errors.append(exc)

	threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join()

	assert not errors
	for index in range(4):
		assert _count(metrics_dir, Store.NETWORK, f"net/if{index}/rx") == 20


@pytest.mark.parametrize("content", [b"", b"S", b"not a database" * 100], ids=["empty", "one-byte", "non-sqlite"])
def test_verify_store_file_rejects_a_file_without_a_store(tmp_path: Path, content: bytes):
	path = tmp_path / "metrics.db"
	path.write_bytes(content)

	assert tsdb.verify_store_file(path)
	assert path.read_bytes() == content


def test_verify_store_file_accepts_an_exported_store_and_rejects_it_truncated(metrics_dir: Path, tmp_path: Path):
	tsdb.open_all(metrics_dir)
	exported = tsdb.export_store_range(metrics_dir, Store.METRICS, tmp_path / "export.db", 30)
	data = exported.read_bytes()

	assert tsdb.verify_store_file(exported) == []
	exported.write_bytes(data[: len(data) // 2])
	assert tsdb.verify_store_file(exported)
