#!/usr/bin/env python3
#
# app/db/speedtest_series.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Speedtest results as numeric series ``speedtest/<master|node_id>/<metric>`` in the speedtest store.

Text fields (server, TLS, country) are not kept per point; they live only in the
latest-result settings.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from . import tsdb

MASTER_SOURCE = "master"
METRICS = ("download_mbit", "upload_mbit", "rtt_ms", "jitter_ms", "server_asn")
_PREFIX = "speedtest" + "/"
_LOOKAHEAD = timedelta(days=1)


def _numeric(value: Any) -> float | None:
	if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
		return None
	return float(value)


def write_result(tsdb_dir: Path, source: str, result: Mapping[str, Any], at: datetime) -> int:
	"""Write the numeric fields of a successful result at *at*; return the accepted count."""
	batch = {}
	for metric in METRICS:
		value = _numeric(result.get(metric))
		if value is not None:
			batch[(tsdb.speedtest_series_name(source, metric), tsdb.SeriesKind.GAUGE)] = [(at, round(value, 2))]
	return tsdb.write_many(tsdb_dir, tsdb.Store.SPEEDTEST, batch) if batch else 0


def read_history(tsdb_dir: Path, source: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
	"""Return the results of one source in ``[start, end)``, oldest first, as history entries."""
	by_ts: dict[int, dict[str, Any]] = {}
	for metric in METRICS:
		points = tsdb.read_points(
			tsdb_dir,
			tsdb.Store.SPEEDTEST,
			tsdb.speedtest_series_name(source, metric),
			start,
			end,
		)
		for point in points:
			value = int(point.value) if metric == "server_asn" else point.value
			by_ts.setdefault(point.ts, {})[metric] = value
	history = []
	for ts_us in sorted(by_ts):
		entry: dict[str, Any] = {
			"status": "ok",
			**by_ts[ts_us],
			"ts": tsdb.from_us(ts_us).isoformat(),
		}
		if source != MASTER_SOURCE:
			entry["node_id"] = source
		history.append(entry)
	return history


def list_sources(tsdb_dir: Path) -> set[str]:
	"""Return every source (master and node ids) that has at least one series."""
	names = tsdb.list_series_ids(tsdb_dir, tsdb.Store.SPEEDTEST, _PREFIX)
	return {name.split("/")[1] for name in names}


def latest(tsdb_dir: Path, source: str, since: datetime, now: datetime) -> dict[str, Any] | None:
	"""Return the newest result of one source since *since*, or ``None``."""
	history = read_history(tsdb_dir, source, since, now + _LOOKAHEAD)
	return history[-1] if history else None


def latest_by_source(tsdb_dir: Path, since: datetime, now: datetime) -> dict[str, dict[str, Any]]:
	"""Return the newest result per source (the master under ``MASTER_SOURCE``)."""
	found = {source: latest(tsdb_dir, source, since, now) for source in list_sources(tsdb_dir)}
	return {source: entry for source, entry in found.items() if entry is not None}


def delete_all(tsdb_dir: Path) -> int:
	"""Delete every speedtest series; return how many were removed."""
	return tsdb.delete_series_prefix(tsdb_dir, tsdb.Store.SPEEDTEST, _PREFIX)


def storage_stats(tsdb_dir: Path, now: datetime) -> dict[str, Any]:
	"""Return the store path, its size in bytes and the number of stored results."""
	base = Path(tsdb.get_store(tsdb_dir, tsdb.Store.SPEEDTEST).path)
	epoch = tsdb.from_us(0)
	records = sum(
		len(tsdb.read_points(tsdb_dir, tsdb.Store.SPEEDTEST, name, epoch, now + _LOOKAHEAD))
		for name in tsdb.list_series_ids(tsdb_dir, tsdb.Store.SPEEDTEST, _PREFIX)
		if name.endswith("/download_mbit")
	)
	return {"path": str(base), "size_bytes": tsdb.store_file_bytes(base), "record_count": records}
