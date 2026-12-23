#!/usr/bin/env python3
#
# tests/test_dns_trend_tsdb.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""DNS trend from the TSDB covers the whole requested window.

The per-minute counts live in the DNS store as one point per minute and
series; the trend sums them into epoch-aligned buckets without a point cap.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import dns
from app.api.auth import require_admin
from app.api.dns import _blocklist_mtime, _compute_trend_data_tsdb_sync, _format_tsdb_timestamp
from app.db import tsdb
from app.dns.ingestion_writer import DNS_SERIES_BLOCKED, DNS_SERIES_TOTAL
from app.utils.deps import get_dns_dir, get_tsdb_dir


@pytest.fixture
def metrics_dir(tmp_path: Path):
	path = tmp_path / "metrics"
	path.mkdir(mode=0o700)
	tsdb.open_all(path)
	yield path
	tsdb.close_all(path)


def _seed(path: Path, minutes: int) -> None:
	"""Write a total of 2 per minute and, every third minute, a blocked count of 1."""
	base = datetime.now(UTC).replace(second=0, microsecond=0)
	total = [(base - timedelta(minutes=i), 2) for i in range(minutes)]
	blocked = [(base - timedelta(minutes=i), 1) for i in range(0, minutes, 3)]
	tsdb.write_many(
		path,
		tsdb.Store.DNS,
		{(DNS_SERIES_TOTAL, tsdb.SeriesKind.GAUGE): total, (DNS_SERIES_BLOCKED, tsdb.SeriesKind.GAUGE): blocked},
	)


def test_short_range_sums_the_minute_counts(metrics_dir: Path):
	_seed(metrics_dir, 180)
	data = _compute_trend_data_tsdb_sync(metrics_dir, 4, 15)
	assert sum(data["total"]) == 2 * 180
	assert sum(data["blocked"]) == 60
	assert data["hours"] == 4
	assert data["bucket_minutes"] == 15
	assert all(b <= t for b, t in zip(data["blocked"], data["total"], strict=True))


def test_long_range_is_not_capped(metrics_dir: Path):
	minutes = 10_500  # about 7.3 days of one-minute points
	_seed(metrics_dir, minutes)
	data = _compute_trend_data_tsdb_sync(metrics_dir, 240, 1440)
	assert sum(data["total"]) == 2 * minutes
	assert sum(data["blocked"]) == len(range(0, minutes, 3))


def test_empty_store_gives_an_all_zero_trend(metrics_dir: Path):
	data = _compute_trend_data_tsdb_sync(metrics_dir, 2, 5)
	assert sum(data["total"]) == 0
	assert len(data["labels"]) == len(data["total"]) > 0


@pytest.mark.parametrize(
	"raw",
	["2026-05-01T14:03:07.250000+00:00", "2026-05-01T16:03:07+02:00", "2026-05-01T14:03:07Z"],
)
def test_query_log_timestamp_is_an_explicit_utc_instant(raw):
	assert _format_tsdb_timestamp(raw) == "2026-05-01T14:03:07Z"


@pytest.mark.parametrize("raw", ["", "garbage", "2026-05-01T14:03:07"])
def test_query_log_timestamp_rejects_unusable_and_naive_values(raw):
	assert _format_tsdb_timestamp(raw) == ""


def test_blocklist_updated_at_is_a_z_instant(tmp_path, monkeypatch):
	blocklist = tmp_path / "blocklist.conf"
	blocklist.write_text("x")
	monkeypatch.setattr("app.api.dns.unbound.get_blocklist_file", lambda: blocklist)
	value = _blocklist_mtime()
	assert value is not None and value.endswith("Z")
	assert datetime.fromisoformat(value).utcoffset() == timedelta(0)


def test_deleting_query_logs_clears_the_trend(metrics_dir: Path, tmp_path: Path):
	_seed(metrics_dir, 60)
	dns_dir = tmp_path / "dns"
	dns_dir.mkdir()
	app = FastAPI()
	app.include_router(dns.router, prefix="/api/dns")
	app.dependency_overrides[get_dns_dir] = lambda: dns_dir
	app.dependency_overrides[get_tsdb_dir] = lambda: metrics_dir
	app.dependency_overrides[require_admin] = lambda: {"is_admin": 1}
	with TestClient(app) as http:
		before = http.get("/api/dns/trend", params={"hours": 2, "bucket_minutes": 15}).json()["data"]
		assert sum(before["total"]) == 120
		assert http.delete("/api/dns/logs").status_code == 200
		after = http.get("/api/dns/trend", params={"hours": 2, "bucket_minutes": 15}).json()["data"]
	assert sum(after["total"]) == 0
	assert sum(after["blocked"]) == 0
