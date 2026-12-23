#!/usr/bin/env python3
#
# app/api/network_stats.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Network interface statistics API for real-time bandwidth monitoring.

Reads kernel network counters from /sys/class/net/<interface>/statistics/
to provide host and WireGuard interface throughput data.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from ..db.sqlite_interfaces import list_interfaces
from ..utils.deps import get_config, get_conn
from .auth import get_current_user
from .response import ok_response

_log = logging.getLogger(__name__)

router = APIRouter(tags=["network"])

__all__ = ["router", "sample_network_stats"]

# TSDB synthetic key for network stats

# Time range mapping for history queries
NETWORK_RANGE_TO_HOURS = {
	"1h": 1,
	"6h": 6,
	"24h": 24,
	"7d": 7 * 24,
}

# Cache for previous readings (interface -> (timestamp, rx_bytes, tx_bytes))
_prev_stats: dict[str, tuple[float, int, int]] = {}
_prev_stats_lock = threading.Lock()

# Response cache to prevent hammering sysfs
_cache: dict[str, Any] = {"interfaces": []}
_cache_ts: float = 0.0
# Guards _cache/_cache_ts and serialises the sysfs sampling that fills them.
_cache_lock = threading.Lock()
_CACHE_TTL = 0.5  # seconds - minimum interval between sysfs reads

# Cache for primary interface detection (changes rarely)
_primary_iface_cache: str | None = None
_primary_iface_cache_ts: float = 0.0
_PRIMARY_IFACE_CACHE_TTL = 30.0  # seconds

# Interfaces to skip (virtual/docker/bridge)
_SKIP_PREFIXES = frozenset(("lo", "docker", "br-", "br", "veth", "virbr"))


def _get_primary_interface() -> str | None:
	"""Detect the system's primary outbound network interface (default route).

	Reads /proc/net/route for the entry with Destination=0.0.0.0 and
	Mask=0.0.0.0 (all values in hex). Caches results for performance.

	Returns:
	    Interface name (e.g., 'eth0', 'enp0s3') or None if detection fails.
	"""
	global _primary_iface_cache, _primary_iface_cache_ts
	now = time.monotonic()

	if _primary_iface_cache is not None and (now - _primary_iface_cache_ts) < _PRIMARY_IFACE_CACHE_TTL:
		return _primary_iface_cache

	primary = None
	try:
		with Path("/proc/net/route").open() as fh:
			next(fh)  # skip header line
			for line in fh:
				parts = line.split()
				# Columns: Iface Dest Gateway Flags RefCnt Use Metric Mask ...
				if len(parts) >= 8 and parts[1] == "00000000" and parts[7] == "00000000":
					primary = parts[0]
					break
	except OSError, StopIteration, IndexError:
		_log.debug("Could not detect default route interface")

	_primary_iface_cache = primary
	_primary_iface_cache_ts = now
	return primary


def _is_physical_or_wg(name: str) -> bool:
	"""Check if interface is physical or WireGuard (not loopback/docker/veth)."""
	return all(not name.startswith(prefix) for prefix in _SKIP_PREFIXES)


def _counter_delta(current: int, previous: int) -> int:
	"""Return the byte delta between two readings; a decrease is a reset and yields 0.

	Linux counters are 64-bit, so a wrap correction would invent a spike.
	"""
	return max(0, current - previous)


def _read_interface_stats(name: str) -> tuple[int, int] | None:
	"""Read RX/TX bytes from /sys/class/net/<name>/statistics/."""
	stats_dir = Path(f"/sys/class/net/{name}/statistics")
	try:
		rx_bytes = int((stats_dir / "rx_bytes").read_text().strip())
		tx_bytes = int((stats_dir / "tx_bytes").read_text().strip())
		return rx_bytes, tx_bytes
	except FileNotFoundError, ValueError, PermissionError:
		return None


def _is_wg_interface(name: str) -> bool:
	"""Check if interface is a WireGuard interface.

	Primary check: Look for DEVTYPE=wireguard in uevent (kernel >= 5.6).
	Fallback: Check naming convention (wg*) and absence of physical device.
	"""
	uevent_path = Path(f"/sys/class/net/{name}/uevent")
	try:
		content = uevent_path.read_text()
		if "DEVTYPE=wireguard" in content:
			return True
	except FileNotFoundError, PermissionError:
		pass

	# Fallback for older kernels: wg* naming + no physical device
	# (WireGuard virtual interfaces lack /sys/class/net/<name>/device)
	if name.startswith("wg"):
		device_path = Path(f"/sys/class/net/{name}/device")
		return not device_path.exists()

	return False


def _get_all_interface_stats(wg_visibility: dict[str, bool] | None = None) -> dict[str, Any]:
	"""Get statistics for all relevant interfaces (thread-safe wrapper)."""
	with _cache_lock:
		return _collect_interface_stats(wg_visibility)


def _collect_interface_stats(wg_visibility: dict[str, bool] | None = None) -> dict[str, Any]:
	"""Collect interface statistics. Caller must hold _cache_lock.

	Thread-safe: Uses lock to protect shared _prev_stats dict.
	Caches results for _CACHE_TTL seconds to prevent hammering sysfs.

	Args:
	    wg_visibility: Optional dict mapping WG interface names to their
	        show_on_dashboard setting. If None, all WG interfaces are shown.
	"""
	global _cache_ts

	now = time.monotonic()

	# Note: We can't cache when wg_visibility filtering is applied
	# since visibility settings may change. Only cache raw stats.
	cache_valid = (now - _cache_ts < _CACHE_TTL) and wg_visibility is None
	if cache_valid:
		return _cache.copy()

	net_path = Path("/sys/class/net")
	if not net_path.is_dir():
		return {"interfaces": [], "error": "Network stats unavailable"}

	primary_iface = _get_primary_interface()

	results: list[dict[str, Any]] = []
	seen: set[str] = set()

	for iface_path in net_path.iterdir():
		name = iface_path.name

		# Skip virtual interfaces
		if not _is_physical_or_wg(name):
			continue

		stats = _read_interface_stats(name)
		if stats is None:
			continue

		seen.add(name)
		rx_bytes, tx_bytes = stats
		is_wg = _is_wg_interface(name)

		# Filter WG interfaces based on visibility setting
		if is_wg and wg_visibility is not None and not wg_visibility.get(name, True):
			continue

		# For non-WG interfaces, only include the primary interface
		if not is_wg and primary_iface and name != primary_iface:
			continue

		# Calculate rates with thread-safe access to previous data
		rx_rate = 0.0
		tx_rate = 0.0

		with _prev_stats_lock:
			if name in _prev_stats:
				prev_ts, prev_rx, prev_tx = _prev_stats[name]
				elapsed = now - prev_ts

				if elapsed > 0.1:  # At least 100ms between samples
					rx_delta = _counter_delta(rx_bytes, prev_rx)
					tx_delta = _counter_delta(tx_bytes, prev_tx)

					rx_rate = rx_delta / elapsed  # bytes/sec
					tx_rate = tx_delta / elapsed  # bytes/sec

			# Store current reading for next calculation
			_prev_stats[name] = (now, rx_bytes, tx_bytes)

		iface_data = {
			"name": name,
			"is_wg": is_wg,
			"rx_bytes": rx_bytes,
			"tx_bytes": tx_bytes,
			"rx_rate": round(rx_rate, 1),  # bytes/sec
			"tx_rate": round(tx_rate, 1),  # bytes/sec
		}

		# Mark primary host interface
		if not is_wg and name == primary_iface:
			iface_data["is_primary"] = True

		results.append(iface_data)

	# Prune stale entries (interfaces that disappeared)
	with _prev_stats_lock:
		stale = set(_prev_stats.keys()) - seen
		for key in stale:
			del _prev_stats[key]
			_log.debug("Pruned stale interface from stats cache: %s", key)

	# Sort: WireGuard interfaces first, then by name
	results.sort(key=lambda x: (not x["is_wg"], x["name"]))

	# Only cache UNFILTERED results. Storing a visibility-filtered snapshot
	# here would let a dashboard request poison the cache that the scheduler
	# reads as "all interfaces", silently dropping hidden interfaces from the
	# recorded time series depending on request timing.
	result = {"interfaces": results}
	if wg_visibility is None:
		_cache.clear()
		_cache.update(result)
		_cache_ts = now

	return result


@router.get("/network/stats")
async def get_network_stats(
	_: Any = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Get real-time network interface statistics.

	Returns RX/TX byte counters and calculated rates (bytes/sec) for:
	- Primary host interface (the default route interface)
	- WireGuard interfaces (filtered by show_on_dashboard setting)

	Call this endpoint repeatedly (~1-2s intervals) to get accurate rate data.
	The first call returns rates of 0 as no previous sample exists.

	Results are cached for 500ms to prevent excessive sysfs reads under load.
	"""

	# Fetch WG interface visibility settings from database
	def get_wg_visibility() -> dict[str, bool]:
		# list_interfaces() returns sqlite3.Row objects, which support key
		# lookup but have no .get() method — use keys() to check presence.
		interfaces = list_interfaces(conn)
		return {
			# `.keys()` is required, not redundant: these are sqlite3.Row objects,
			# where `in` iterates *values*, so `"show_on_dashboard" in iface` is
			# always False and would silently force every interface visible.
			# sqlite3.Row also has no .get(), so the ternary cannot collapse either.
			iface["name"]: bool(iface["show_on_dashboard"] if "show_on_dashboard" in iface.keys() else 1)  # noqa: SIM118
			for iface in interfaces
		}

	wg_visibility = await run_in_threadpool(get_wg_visibility)
	data = await run_in_threadpool(_get_all_interface_stats, wg_visibility)
	return ok_response(data=data)


def sample_network_stats(tsdb_dir: Path) -> int:
	"""Sample current network stats and persist them to the network store.

	Called by the scheduled task every 30 seconds. Writes the ``rx``, ``tx``
	and combined ``total`` rate of every interface as gauge series
	``net/<interface>/<metric>``.

	Returns:
	    Number of interfaces written.
	"""
	from ..db import tsdb

	# Get raw stats without visibility filter for persistence
	interfaces = _get_all_interface_stats(wg_visibility=None).get("interfaces", [])
	sampled_at = datetime.now(UTC)
	batch: dict[tuple[str, tsdb.SeriesKind], list[tuple[datetime, float]]] = {}
	written = 0
	for iface in interfaces:
		rx_rate = iface.get("rx_rate", 0)
		tx_rate = iface.get("tx_rate", 0)
		values = {"rx": rx_rate, "tx": tx_rate, "total": rx_rate + tx_rate}
		try:
			names = {metric: tsdb.net_series_name(iface["name"], metric) for metric in values}
		except ValueError:
			_log.warning("NETWORK_STATS_SAMPLE skipped interface with an unusable name")
			continue
		for metric, value in values.items():
			batch[(names[metric], tsdb.SeriesKind.GAUGE)] = [(sampled_at, round(value, 1))]
		written += 1

	tsdb.write_many(tsdb_dir, tsdb.Store.NETWORK, batch)
	return written


@router.get("/network/stats/history")
async def get_network_stats_history(
	request: Request,
	interface: str = Query(..., min_length=1, max_length=15, description="Interface name (e.g., wg0, eth0)"),
	range: Literal["1h", "6h", "24h", "7d"] = Query("1h", description="Time range: 1h, 6h, 24h, 7d"),  # noqa: A002  (the name is part of the HTTP API (?range=1h); renaming it would break clients)
	_: Any = Depends(get_current_user),
):
	"""Get historical network stats for sparkline display.

	Returns time-series data points for the specified interface within
	the given time range. Data is sampled every 30 seconds.

	Response format:
	```json
	{
	    "data": {
	        "interface": "wg0",
	        "range": "1h",
	        "points": [
	            {"ts": "2026-03-18T10:00:00Z", "rx": 1234.5, "tx": 567.8, "total": 1802.3},
	            ...
	        ]
	    }
	}
	```
	"""
	from ..db import tsdb

	cfg = get_config(request)

	# `range` is constrained by the Literal above, so an unknown value is
	# rejected with 422 instead of silently degrading to 1h.
	hours = NETWORK_RANGE_TO_HOURS[range]
	since = datetime.now(UTC) - timedelta(hours=hours)
	# Derive the point cap from the requested window (30s sampling = 120/h)
	# plus headroom. A fixed 7200 silently truncated 7d to ~2.5 days.
	point_limit = min(hours * 120 + 120, 21_000)

	end = datetime.now(UTC) + timedelta(seconds=1)

	def query_history():
		try:
			series = {
				metric: tsdb.read_points(
					cfg.tsdb_dir,
					tsdb.Store.NETWORK,
					tsdb.net_series_name(interface, metric),
					since,
					end,
					limit=point_limit,
				)
				for metric in ("rx", "tx", "total")
			}
		except Exception as e:
			_log.warning("Failed to query network stats history: %s", e)
			return []
		by_ts: dict[int, dict[str, float]] = {}
		for metric, pts in series.items():
			for pt in pts:
				by_ts.setdefault(pt.ts, {})[metric] = pt.value
		return [
			{
				"ts": tsdb.from_us(ts_us).isoformat(),
				"rx": values.get("rx", 0),
				"tx": values.get("tx", 0),
				"total": values.get("total", 0),
			}
			for ts_us, values in sorted(by_ts.items())
		]

	points = await run_in_threadpool(query_history)

	return ok_response(
		data={
			"interface": interface,
			"range": range,
			"points": points,
		}
	)
