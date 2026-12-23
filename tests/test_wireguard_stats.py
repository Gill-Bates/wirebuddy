#!/usr/bin/env python3
#
# tests/test_wireguard_stats.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Per-peer traffic buckets computed from the counter series of the metrics store."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.api.wireguard_stats import _counter_buckets
from app.db import tsdb

_KEY = "ab/c+" + "A" * 38 + "="
_T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def metrics_dir(tmp_path: Path):
	path = tmp_path / "metrics"
	path.mkdir(mode=0o700)
	yield path
	tsdb.close_all(path)


def _write_rx(metrics_dir: Path, values: list[float]) -> None:
	name = tsdb.peer_series_name(_KEY, "rx_bytes")
	points = [(_T0 + timedelta(minutes=i), v) for i, v in enumerate(values)]
	tsdb.write_points(metrics_dir, tsdb.Store.METRICS, name, points, tsdb.SeriesKind.COUNTER)


def _buckets(metrics_dir: Path, since: datetime) -> dict[str, float]:
	return _counter_buckets(metrics_dir, _KEY, "rx_bytes", since - timedelta(minutes=5), since, _T0 + timedelta(hours=1), 300)


def test_counter_buckets_sum_steps_and_treat_a_decrease_as_a_restart(metrics_dir: Path):
	# 0 -> 100 -> 150 (minutes 0..2), restart to 20 at minute 3, 50 at minute 4
	_write_rx(metrics_dir, [0, 100, 150, 20, 50])
	buckets = _buckets(metrics_dir, _T0)
	assert buckets == {_T0.isoformat(): 150.0 + 20.0 + 30.0}


def test_counter_buckets_of_an_unknown_peer_are_empty(metrics_dir: Path):
	assert _buckets(metrics_dir, _T0) == {}


def test_deleting_a_peer_removes_its_series_only(metrics_dir: Path):
	_write_rx(metrics_dir, [1, 2])
	other = "B" * 43 + "="
	tsdb.write_points(metrics_dir, tsdb.Store.METRICS, tsdb.peer_series_name(other, "rx_bytes"), [(_T0, 1)], tsdb.SeriesKind.COUNTER)
	assert tsdb.delete_series_prefix(metrics_dir, tsdb.Store.METRICS, tsdb.peer_series_prefix(_KEY)) == 1
	assert tsdb.lookup_series_id(metrics_dir, tsdb.Store.METRICS, tsdb.peer_series_name(_KEY, "rx_bytes")) is None
	assert tsdb.lookup_series_id(metrics_dir, tsdb.Store.METRICS, tsdb.peer_series_name(other, "rx_bytes")) is not None
