#!/usr/bin/env python3
#
# tests/test_traffic_truncation.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Country/ASN traffic is summed over the whole requested window from numeric series.

The endpoints sum the series of the metrics store, so no point cap decides completeness.
``truncated``/``effective_hours`` stay in the response for compatibility and report a
complete window. Per-peer data of the ASN view exists for the busiest ASNs of a sample only.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from app.api.wireguard_stats_country import (
	_compute_asn_traffic,
	_compute_country_traffic,
)
from app.api.wireguard_utils import bytes_to_unit
from app.db import geo_series, tsdb
from app.utils.time import utcnow


@pytest.fixture
def metrics_dir(tmp_path: Path):
	path = tmp_path / "metrics"
	path.mkdir(mode=0o700)
	yield path
	tsdb.close_all(path)


def _info(rx: int, tx: int, by_peer: dict[str, tuple[int, int]] | None = None) -> dict[str, Any]:
	peers = by_peer or {}
	return {
		"rx": rx,
		"tx": tx,
		"peers": sorted(peers),
		"by_peer": {name: {"rx": r, "tx": t} for name, (r, t) in peers.items()},
	}


def _by_code(data) -> dict[str, Any]:
	return {c.code: c for c in data.countries}


def test_window_with_many_samples_is_summed_completely(metrics_dir: Path):
	now = utcnow()
	count = 150
	for i in range(count):
		geo_series.write_sample(
			metrics_dir,
			{"DE": _info(1_000_000, 2_000_000)},
			{},
			now - timedelta(hours=4 * i),
		)
	data = _compute_country_traffic(metrics_dir, hours=720)
	assert data.requested_hours == 720
	assert data.truncated is False
	assert data.effective_hours == 720.0
	de = _by_code(data)["DE"]
	assert de.rx == round(bytes_to_unit(count * 1_000_000, data.display_unit), 2)
	assert de.tx == round(bytes_to_unit(count * 2_000_000, data.display_unit), 2)


def test_samples_outside_the_window_are_not_counted(metrics_dir: Path):
	now = utcnow()
	geo_series.write_sample(metrics_dir, {"DE": _info(500, 0)}, {}, now - timedelta(hours=30))
	geo_series.write_sample(metrics_dir, {"DE": _info(70, 0)}, {}, now - timedelta(hours=2))
	data = _compute_country_traffic(metrics_dir, hours=24)
	assert data.display_unit == "B"
	assert _by_code(data)["DE"].rx == 70.0


def test_peer_filter_uses_per_peer_series_and_peers_are_unioned(metrics_dir: Path):
	now = utcnow()
	first = {"DE": _info(100, 10, {"Alice": (70, 7), "Bob": (30, 3)})}
	second = {"DE": _info(200, 20, {"Bob": (120, 12), "Carol": (80, 8)})}
	geo_series.write_sample(metrics_dir, first, {}, now - timedelta(minutes=2))
	geo_series.write_sample(metrics_dir, second, {}, now - timedelta(minutes=1))
	everyone = _by_code(_compute_country_traffic(metrics_dir, hours=1))["DE"]
	assert everyone.peer_names == ["Alice", "Bob", "Carol"]
	assert everyone.peers == 3
	assert (everyone.rx, everyone.tx) == (300.0, 30.0)
	bob = _compute_country_traffic(metrics_dir, hours=1, peer_filter="Bob")
	assert (_by_code(bob)["DE"].rx, _by_code(bob)["DE"].tx) == (150.0, 15.0)
	assert _by_code(bob)["DE"].peer_names == ["Bob"]
	assert _compute_country_traffic(metrics_dir, hours=1, peer_filter="Nobody").countries == []


def test_peer_names_with_separator_and_percent_survive(metrics_dir: Path):
	now = utcnow()
	peer = "lab/phone %2F é"
	geo_series.write_sample(
		metrics_dir,
		{"DE": _info(10, 5, {peer: (10, 5)})},
		{},
		now - timedelta(minutes=1),
	)
	data = _compute_country_traffic(metrics_dir, hours=1, peer_filter=peer)
	assert (_by_code(data)["DE"].rx, _by_code(data)["DE"].tx) == (10.0, 5.0)
	assert _by_code(_compute_country_traffic(metrics_dir, hours=1))["DE"].peer_names == [peer]


def test_asn_totals_sum_and_name_is_unknown(metrics_dir: Path):
	now = utcnow()
	for i in range(3):
		geo_series.write_sample(
			metrics_dir,
			{},
			{"13335": _info(100, 50, {"Alice": (100, 50)})},
			now - timedelta(minutes=10 - i),
		)
	data = _compute_asn_traffic(metrics_dir, hours=1)
	assert [a.asn for a in data.asns] == ["13335"]
	assert data.asns[0].name == "Unknown"
	assert (data.asns[0].rx, data.asns[0].tx) == (300.0, 150.0)
	assert data.truncated is False


def test_asn_peer_series_exist_only_for_the_busiest_asns(metrics_dir: Path):
	now = utcnow()
	count = geo_series.ASN_PEER_TOP_N + 5
	asn = {str(64500 + i): _info(1000 + i, 10, {"Alice": (1000 + i, 10)}) for i in range(count)}
	geo_series.write_sample(metrics_dir, {}, asn, now - timedelta(minutes=1))
	names = tsdb.list_series_ids(metrics_dir, tsdb.Store.METRICS, "asn/")
	totals = {n for n in names if n.endswith("/rx") and "/peer/" not in n}
	with_peer = {n.split("/")[1] for n in names if "/peer/" in n}
	assert len(totals) == count
	assert len(with_peer) == geo_series.ASN_PEER_TOP_N
	assert str(64500 + count - 1) in with_peer and "64500" not in with_peer
	assert len(_compute_asn_traffic(metrics_dir, hours=1).asns) == count


def test_series_limit_stops_new_series_but_keeps_existing_ones(metrics_dir: Path, monkeypatch):
	now = utcnow()
	monkeypatch.setattr(geo_series, "MAX_SERIES_PER_PREFIX", 4)
	geo_series.write_sample(
		metrics_dir,
		{"DE": _info(1, 1), "US": _info(2, 2)},
		{},
		now - timedelta(minutes=2),
	)
	geo_series.write_sample(
		metrics_dir,
		{"DE": _info(10, 10), "FR": _info(5, 5)},
		{},
		now - timedelta(minutes=1),
	)
	data = _by_code(_compute_country_traffic(metrics_dir, hours=1))
	assert set(data) == {"DE", "US"}
	assert (data["DE"].rx, data["DE"].tx) == (11.0, 11.0)


def test_store_failure_is_an_error_not_empty_traffic(metrics_dir: Path, monkeypatch):
	def _boom(*_a, **_k):
		raise OSError("store unreadable")

	monkeypatch.setattr(geo_series, "read_window", _boom)
	with pytest.raises(HTTPException) as exc:
		_compute_country_traffic(metrics_dir, hours=24)
	assert exc.value.status_code == 503
	with pytest.raises(HTTPException):
		_compute_asn_traffic(metrics_dir, hours=24)
