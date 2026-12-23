#!/usr/bin/env python3
#
# tests/test_network_stats.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Interface counter deltas: a decrease is a reset and never a fabricated spike."""

from __future__ import annotations

import pytest

from app.api.network_stats import _counter_delta

_GIB = 2**30


@pytest.mark.parametrize(
	("current", "previous", "expected"),
	[
		(1_500, 1_000, 500),  # normal growth
		(1_000, 1_000, 0),  # unchanged
		(10, 5_000, 0),  # reset below 2**32
		(int(4.4 * _GIB), int(4.5 * _GIB), 0),  # reset above 2**32, deficit within 2**32
		(100, 2**40, 0),  # reset from a large 64-bit value
		(2**33 + 7, 2**33, 7),  # growth across the 32-bit boundary
	],
)
def test_counter_delta(current: int, previous: int, expected: int) -> None:
	assert _counter_delta(current, previous) == expected


def test_network_sampler_and_history_round_trip(monkeypatch, tmp_path) -> None:
	import asyncio
	from types import SimpleNamespace

	from app.api import network_stats
	from app.db import tsdb

	tsdb_dir = tmp_path / "metrics"
	tsdb_dir.mkdir(mode=0o700)
	monkeypatch.setattr(
		network_stats,
		"_get_all_interface_stats",
		lambda wg_visibility=None: {"interfaces": [{"name": "wg0", "rx_rate": 10.04, "tx_rate": 5.0}, {"name": "bad/name", "rx_rate": 1}]},
	)
	request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(config=SimpleNamespace(tsdb_dir=tsdb_dir))))
	monkeypatch.setattr(network_stats, "get_config", lambda _request: request.app.state.config)
	try:
		assert network_stats.sample_network_stats(tsdb_dir) == 1
		response = asyncio.run(network_stats.get_network_stats_history(request, interface="wg0", range="1h", _=None))
		points = response["data"]["points"]
		assert [(p["rx"], p["tx"], p["total"]) for p in points] == [(10.0, 5.0, 15.0)]
		empty = asyncio.run(network_stats.get_network_stats_history(request, interface="eth9", range="1h", _=None))
		assert empty["data"]["points"] == []
	finally:
		tsdb.close_all(tsdb_dir)
