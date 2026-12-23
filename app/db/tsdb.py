#!/usr/bin/env python3
#
# app/db/tsdb.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Time-series storage facade over ``gillbates-tsdb-sqlite``.

One SQLite store file per retention group lives in the metrics directory
(``Config.tsdb_dir``). Every call blocks: run it with ``asyncio.to_thread`` or
``run_in_threadpool``. Write serialization is the library's ``BEGIN IMMEDIATE``.
Old JSONL files of earlier versions are neither read, written nor deleted.
"""

from __future__ import annotations

import logging
import math
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from gillbates_sqlite_toolkit import SqliteToolkitError
from gillbates_tsdb_sqlite import (
	TS_MAX,
	VALUE_ABS_MAX,
	InvalidPointError,
	Point,
	RetentionPolicy,
	SeriesKind,
	SeriesKindError,
	StoreBusyError,
	StoreOptions,
	TsdbError,
	TsdbStore,
	open_store,
)

from .sqlite_settings import get_dns_log_retention_days, get_speedtest_retention_days, get_tsdb_retention_days

_log = logging.getLogger(__name__)

__all__ = [
	"RetentionPlan",
	"SeriesKind",
	"Store",
	"TsdbError",
	"close_all",
	"delete_series_prefix",
	"dns_series_name",
	"export_store_range",
	"from_us",
	"get_db_stats",
	"get_store",
	"list_series_ids",
	"lookup_series_id",
	"maintain",
	"net_series_name",
	"open_all",
	"peer_series_name",
	"peer_series_prefix",
	"read_points",
	"reset_all",
	"retention_plan_from_settings",
	"series_id",
	"series_name",
	"speedtest_series_name",
	"store_file_bytes",
	"swap_stores",
	"to_us",
	"verify_store_file",
	"write_many",
	"write_points",
]

MINUTE_US = 60_000_000
HOUR_US = 60 * MINUTE_US
DAY_US = 24 * HOUR_US
NETWORK_RETENTION_DAYS = 7
MIN_RETENTION_DAYS = 1  # A retention below one day would prune data that was just written
MAX_SERIES_NAME_LENGTH = 255
_SEPARATOR = "/"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_ONE_US = timedelta(microseconds=1)


class Store(StrEnum):
	"""Store files, one per retention group; the value is the file stem."""

	METRICS = "metrics"  # peer traffic and country/ASN traffic
	NETWORK = "network"
	SPEEDTEST = "speedtest"
	DNS = "dns"


@dataclass(frozen=True, slots=True)
class RetentionPlan:
	"""Retention in days for each store."""

	metrics_days: int
	network_days: int
	speedtest_days: int
	dns_days: int

	def days_for(self, store: Store) -> int:
		"""Return the retention days of *store*, never below one day."""
		days = {
			Store.METRICS: self.metrics_days,
			Store.NETWORK: self.network_days,
			Store.SPEEDTEST: self.speedtest_days,
			Store.DNS: self.dns_days,
		}[store]
		return max(MIN_RETENTION_DAYS, int(days))


def retention_plan_from_settings(conn: sqlite3.Connection) -> RetentionPlan:
	"""Build the retention plan from the settings; read errors propagate."""
	return RetentionPlan(
		metrics_days=get_tsdb_retention_days(conn),
		network_days=NETWORK_RETENTION_DAYS,
		speedtest_days=get_speedtest_retention_days(conn),
		dns_days=get_dns_log_retention_days(conn),
	)


# ---------------------------------------------------------------------------
# Registry and lifecycle
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Entry:
	store: TsdbStore
	ids: dict[str, tuple[int, SeriesKind]]


_registry: dict[tuple[str, Store], _Entry] = {}
_registry_lock = threading.RLock()


def _dir_key(tsdb_dir: Path) -> str:
	return str(Path(tsdb_dir).resolve())


def _options() -> StoreOptions:
	# NORMAL in WAL mode keeps the file consistent and may lose only the last
	# commits on power loss, which is acceptable for sampled metrics.
	return StoreOptions(
		synchronous="NORMAL",
		chunk_window_us=HOUR_US,
		rollup_widths_us=(),
		buffer_max_points=100_000,
	)


def _entry(tsdb_dir: Path, store: Store) -> _Entry:
	key = (_dir_key(tsdb_dir), store)
	with _registry_lock:
		entry = _registry.get(key)
		if entry is None or entry.store.closed:
			opened = open_store(Path(key[0]) / f"{store.value}.db", options=_options())
			entry = _Entry(opened, {})
			_registry[key] = entry
		return entry


def get_store(tsdb_dir: Path, store: Store) -> TsdbStore:
	"""Return the open library store, opening it on first use."""
	return _entry(tsdb_dir, store).store


def open_all(tsdb_dir: Path) -> list[Store]:
	"""Open (and create) every store file and return the degraded stores.

	A corrupt file is renamed into the quarantine directory and replaced by a new store;
	any other rejected file (such as another schema version) stays where it is.

	Raises:
		StoreBusyError: another process holds the store.
	"""
	degraded: list[Store] = []
	for store in Store:
		try:
			_entry(tsdb_dir, store)
		except StoreBusyError:
			raise
		except (TsdbError, SqliteToolkitError, sqlite3.Error) as exc:
			degraded.append(store)
			path = Path(tsdb_dir).resolve() / f"{store.value}.db"
			if not _is_corrupt(path):
				_log.critical("TSDB_OPEN %s rejected, file left unchanged: %s", store.value, exc)
				continue
			try:
				target = _quarantine(path)
				_log.critical("TSDB_OPEN %s is corrupt, renamed to %s and recreated: %s", store.value, target, exc)
				_entry(tsdb_dir, store)
			except (TsdbError, SqliteToolkitError, sqlite3.Error, OSError) as recovery_error:
				_log.critical("TSDB_OPEN %s is corrupt and could not be recreated: %s", store.value, recovery_error)
	return degraded


def _is_corrupt(path: Path) -> bool:
	"""Return True only when SQLite itself reports the file as damaged."""
	if not path.is_file():
		return False
	try:
		with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
			return conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]
	except sqlite3.DatabaseError as exc:
		# Extended result codes keep the primary code in the low byte.
		return getattr(exc, "sqlite_errorcode", 0) & 0xFF in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


def _quarantine(path: Path) -> Path:
	"""Rename a store and its sidecars aside and return the new path of the store."""
	# Outside the metrics directory, which a restore replaces and then discards.
	directory = path.parent.with_name(f"{path.parent.name}-quarantine")
	directory.mkdir(mode=0o700, exist_ok=True)
	target = directory / f"{path.name}.{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}"
	for suffix in ("-wal", "-shm", "-journal", ""):
		source = path.with_name(path.name + suffix)
		if source.exists():
			source.rename(target.with_name(target.name + suffix))
	return target


def close_all(tsdb_dir: Path | None = None) -> dict[str, int]:
	"""Flush, checkpoint and close the stores of *tsdb_dir* (all when ``None``).

	Later calls reopen the files lazily, which restore relies on.
	"""
	wanted = None if tsdb_dir is None else _dir_key(tsdb_dir)
	stats = {"stores": 0, "flushed_points": 0, "errors": 0}
	with _registry_lock:
		keys = [key for key in _registry if wanted is None or key[0] == wanted]
		for key in keys:
			entry = _registry.pop(key)
			try:
				if not entry.store.closed:
					stats["flushed_points"] += entry.store.flush().points_flushed
					entry.store.checkpoint()
			except TsdbError as exc:
				stats["errors"] += 1
				_log.warning("TSDB_CLOSE %s: %s", key[1].value, exc)
			finally:
				entry.store.close()
			stats["stores"] += 1
	return stats


# ---------------------------------------------------------------------------
# Time, values and names
# ---------------------------------------------------------------------------


def to_us(moment: datetime) -> int:
	"""Convert an aware datetime to integer UTC microseconds."""
	if moment.tzinfo is None or moment.utcoffset() is None:
		raise ValueError("timestamps must be timezone-aware")
	return (moment - _EPOCH) // _ONE_US


def from_us(micros: int) -> datetime:
	"""Convert integer UTC microseconds to an aware datetime."""
	return _EPOCH + timedelta(microseconds=micros)


def series_name(*parts: str) -> str:
	"""Join validated name parts with ``/``; a part must not contain ``/`` or NUL."""
	if not parts:
		raise ValueError("a series name needs at least one part")
	for part in parts:
		if not isinstance(part, str) or not part or _SEPARATOR in part or "\x00" in part:
			raise ValueError("invalid series name part")
	name = _SEPARATOR.join(parts)
	if len(name) > MAX_SERIES_NAME_LENGTH:
		raise ValueError("series name too long")
	return name


# Base64 keys contain "/" and "+"; the URL-safe alphabet keeps the mapping injective.
_KEY_TRANSLATION = str.maketrans("/+", "_-")


def peer_series_prefix(public_key: str) -> str:
	"""Prefix of every series of one peer: ``peer/<key>/`` (key in URL-safe form)."""
	return series_name("peer", public_key.translate(_KEY_TRANSLATION)) + _SEPARATOR


def peer_series_name(public_key: str, metric: str) -> str:
	"""Name of a per-peer series: ``peer/<key>/<metric>``, the key in URL-safe form."""
	return series_name("peer", public_key.translate(_KEY_TRANSLATION), metric)


def net_series_name(interface: str, metric: str) -> str:
	"""Name of a per-interface network series: ``net/<interface>/<metric>``."""
	return series_name("net", interface, metric)


def dns_series_name(metric: str) -> str:
	"""Name of a DNS series: ``dns/<metric>``."""
	return series_name("dns", metric)


def speedtest_series_name(source: str, metric: str) -> str:
	"""Name of a speedtest series: ``speedtest/<master|node_id>/<metric>``."""
	return series_name("speedtest", source, metric)


def _clean_value(value: object) -> float | None:
	if isinstance(value, bool) or not isinstance(value, (int, float, str)):
		return None
	try:
		number = float(value)
	except ValueError, OverflowError:
		return None
	if not math.isfinite(number) or abs(number) > VALUE_ABS_MAX:
		return None
	return number


def _clean_points(points: Iterable[tuple[datetime, Any]]) -> list[tuple[int, float]]:
	cleaned: list[tuple[int, float]] = []
	dropped = 0
	for moment, raw in points:
		value = _clean_value(raw)
		ts = to_us(moment)
		if value is None or not 0 <= ts <= TS_MAX:
			dropped += 1
			continue
		cleaned.append((ts, value))
	if dropped:
		_log.warning("TSDB_WRITE dropped %d invalid point(s)", dropped)
	return cleaned


# ---------------------------------------------------------------------------
# Series, writes and reads
# ---------------------------------------------------------------------------


def series_id(tsdb_dir: Path, store: Store, name: str, kind: SeriesKind = SeriesKind.GAUGE) -> int:
	"""Return the id of a series, creating it on first use.

	Raises:
		SeriesKindError: the series exists with another kind.
	"""
	entry = _entry(tsdb_dir, store)
	cached = entry.ids.get(name)
	if cached is None:
		info = entry.store.series(name, kind=kind)
		cached = (info.series_id, info.kind)
		entry.ids[name] = cached
	if cached[1] != kind:
		raise SeriesKindError(f"series {name!r} is a {cached[1].name.lower()} series")
	return cached[0]


def lookup_series_id(tsdb_dir: Path, store: Store, name: str) -> int | None:
	"""Return the id of an existing series, or ``None`` without creating it."""
	entry = _entry(tsdb_dir, store)
	cached = entry.ids.get(name)
	if cached is not None:
		return cached[0]
	info = None
	for kind in SeriesKind:
		try:
			info = entry.store.series(name, kind=kind, create=False)
			break
		except SeriesKindError:
			continue
		except LookupError:
			return None
	if info is None:
		return None
	entry.ids[name] = (info.series_id, info.kind)
	return info.series_id


def list_series_ids(tsdb_dir: Path, store: Store, prefix: str = "") -> dict[str, int]:
	"""Return ``{name: id}`` of every series whose name starts with *prefix*."""
	return {info.name: info.series_id for info in get_store(tsdb_dir, store).list_series() if info.name.startswith(prefix)}


def _write(lib_store: TsdbStore, batch: dict[int, list[tuple[int, float]]]) -> int:
	try:
		return lib_store.write_many(batch).accepted
	except InvalidPointError:
		floor = lib_store.stats().raw_floor_us
		kept = {sid: [p for p in pts if p[0] >= floor] for sid, pts in batch.items()}
		lost = sum(len(pts) for pts in batch.values()) - sum(len(pts) for pts in kept.values())
		_log.warning("TSDB_WRITE dropped %d point(s) below the retention floor", lost)
		kept = {sid: pts for sid, pts in kept.items() if pts}
		return lib_store.write_many(kept).accepted if kept else 0


def write_many(
	tsdb_dir: Path,
	store: Store,
	batch: Mapping[tuple[str, SeriesKind], Iterable[tuple[datetime, Any]]],
) -> int:
	"""Write points of several series in one transaction; return the accepted count.

	Invalid values and points below the retention floor are dropped and logged;
	``StoreBusyError`` propagates (nothing was committed, retrying is safe).
	"""
	prepared: dict[int, list[tuple[int, float]]] = {}
	for (name, kind), points in batch.items():
		cleaned = _clean_points(points)
		if cleaned:
			prepared.setdefault(series_id(tsdb_dir, store, name, kind), []).extend(cleaned)
	if not prepared:
		return 0
	return _write(get_store(tsdb_dir, store), prepared)


def write_points(
	tsdb_dir: Path,
	store: Store,
	name: str,
	points: Iterable[tuple[datetime, Any]],
	kind: SeriesKind = SeriesKind.GAUGE,
) -> int:
	"""Write points of one series; return the accepted count (see ``write_many``)."""
	return write_many(tsdb_dir, store, {(name, kind): points})


def read_points(
	tsdb_dir: Path,
	store: Store,
	name: str,
	start: datetime,
	end: datetime,
	*,
	limit: int | None = None,
) -> list[Point]:
	"""Read ``[start, end)`` oldest first; an unknown series yields an empty list."""
	sid = lookup_series_id(tsdb_dir, store, name)
	if sid is None:
		return []
	return get_store(tsdb_dir, store).read(sid, max(0, to_us(start)), to_us(end), limit=limit)


def delete_series_prefix(tsdb_dir: Path, store: Store, prefix: str) -> int:
	"""Delete every series whose name starts with *prefix*; return how many."""
	entry = _entry(tsdb_dir, store)
	deleted = 0
	for info in entry.store.list_series():
		if info.name.startswith(prefix) and entry.store.delete_series(info.series_id):
			entry.ids.pop(info.name, None)
			deleted += 1
	return deleted


# ---------------------------------------------------------------------------
# Maintenance and statistics
# ---------------------------------------------------------------------------


def maintain(tsdb_dir: Path, plan: RetentionPlan) -> dict[str, int]:
	"""Flush complete windows and apply retention for every store.

	A busy store is skipped until the next run; any other library error is
	raised after the remaining stores were maintained.
	"""
	stats = {
		"stores": 0,
		"points_flushed": 0,
		"chunks_deleted": 0,
		"busy": 0,
	}
	failure: TsdbError | None = None
	for store in Store:
		try:
			lib_store = get_store(tsdb_dir, store)
			stats["points_flushed"] += lib_store.flush().points_flushed
			age = plan.days_for(store) * DAY_US
			stats["chunks_deleted"] += lib_store.retention(RetentionPolicy(raw_max_age_us=age)).chunks_deleted
			stats["stores"] += 1
		except StoreBusyError:
			stats["busy"] += 1
			_log.warning("TSDB_MAINTENANCE %s busy, retrying at the next run", store.value)
		except TsdbError as exc:
			_log.error("TSDB_MAINTENANCE %s failed: %s", store.value, exc)
			failure = failure or exc
	if failure is not None:
		raise failure
	return stats


def store_file_bytes(base: Path) -> int:
	"""Return the size of a store file plus its WAL file (``-shm`` excluded)."""
	total = 0
	for suffix in ("", "-wal"):
		try:
			total += base.with_name(base.name + suffix).stat().st_size
		except OSError:
			continue
	return total


def get_db_stats(tsdb_dir: Path) -> dict[str, int]:
	"""Return storage figures for the settings page.

	``archive_count`` is the number of compressed chunks and
	``compressed_size_bytes`` the size of the store files that hold them.
	"""
	size = 0
	chunks = 0
	files = 0
	for store in Store:
		lib_store = get_store(tsdb_dir, store)
		size += store_file_bytes(Path(lib_store.path))
		chunks += lib_store.stats().chunks
		files += 1
	peers = {parts[1] for name in list_series_ids(tsdb_dir, Store.METRICS, f"peer{_SEPARATOR}") if len(parts := name.split(_SEPARATOR)) == 3}
	return {
		"size_bytes": size,
		"compressed_size_bytes": size,
		"peer_count": len(peers),
		"file_count": files,
		"archive_count": chunks,
	}


def reset_all(tsdb_dir: Path, *, force: bool = False) -> int:
	"""Delete every series of every store; return how many were deleted.

	Raises:
			RuntimeError: when *force* is not ``True``.
	"""
	if not force:
		raise RuntimeError("reset_all requires force=True: this deletes ALL TSDB data")
	deleted = sum(delete_series_prefix(tsdb_dir, store, "") for store in Store)
	_log.info("TSDB reset: deleted %d series", deleted)
	return deleted


# ---------------------------------------------------------------------------
# Backup and restore
# ---------------------------------------------------------------------------


def export_store_range(tsdb_dir: Path, store: Store, dest: Path, days: int) -> Path:
	"""Write a consistent, compacted copy of *store* limited to the last *days* days.

	The copy is made with the library backup (no copy of the live WAL file),
	trimmed in the copy only and compacted with ``VACUUM INTO``. *dest* must not exist
	and its directory must be private (0700). The copy is returned as a closed, WAL-free file.
	"""
	staging = dest.with_name(f"{dest.name}.raw")
	get_store(tsdb_dir, store).backup(staging)
	try:
		copy = open_store(staging)
		try:
			copy.flush()
			age = max(1, int(days)) * DAY_US
			copy.retention(RetentionPolicy(raw_max_age_us=age))
			copy.checkpoint()
		finally:
			copy.close()
		conn = sqlite3.connect(str(staging))
		try:
			conn.execute("VACUUM INTO ?", (str(dest),))
		finally:
			conn.close()
		dest.chmod(0o600)
	finally:
		for suffix in ("", "-wal", "-shm", "-journal"):
			staging.with_name(staging.name + suffix).unlink(missing_ok=True)
	return dest


def verify_store_file(path: Path) -> list[str]:
	"""Open a store file of a backup and verify it; return the problems (empty when healthy).

	Checks integrity, foreign keys, every chunk and the schema fingerprint. The
	file is opened writable (a backup is a rollback-journal copy), so its WAL
	files are removed again after the close.
	"""
	problems: list[str] = []
	try:
		# open_store creates a schema in an empty file, so an empty backup member would pass.
		with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as conn:
			if conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is None:
				return ["the file holds no database"]
		checked = open_store(path)
	except (TsdbError, SqliteToolkitError, sqlite3.Error, OSError) as exc:
		return [f"{type(exc).__name__}: {exc}"]
	try:
		report = checked.verify()
		if not report.ok:
			problems.append(
				f"sqlite_ok={report.sqlite_ok} fk_violations={report.foreign_key_violations} "
				f"chunk_problems={len(report.chunk_problems)} other={list(report.other_problems)}"
			)
	except (TsdbError, SqliteToolkitError, sqlite3.Error, OSError) as exc:
		problems.append(f"{type(exc).__name__}: {exc}")
	finally:
		checked.close()
		for suffix in ("-wal", "-shm"):
			path.with_name(path.name + suffix).unlink(missing_ok=True)
	return problems


def swap_stores(tsdb_dir: Path, swap: Callable[[], None], undo: Callable[[], None]) -> None:
	"""Replace the store files while no other thread can open them.

	Closes the stores of *tsdb_dir*, runs *swap*, reopens and verifies every
	store. On any failure the stores are closed again, *undo* restores the old
	files and the original error is raised; the stores reopen lazily afterwards.
	"""
	with _registry_lock:
		close_all(tsdb_dir)
		try:
			swap()
			for store in Store:
				report = get_store(tsdb_dir, store).verify()
				if not report.ok:
					raise TsdbError(f"restored {store.value} store failed verification")
		except BaseException:
			close_all(tsdb_dir)
			undo()
			raise
