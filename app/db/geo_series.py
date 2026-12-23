#!/usr/bin/env python3
#
# app/db/geo_series.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Country and ASN traffic as numeric series in the metrics store.

Every sample delta is a GAUGE point; the window total is the SUM of its points.
Names: ``<geo|asn>/<key>/<rx|tx>`` and ``<geo|asn>/<key>/peer/<peer>/<rx|tx>``
(peer names percent-encoded). Every call blocks: use a worker thread.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from gillbates_tsdb_sqlite import Reducer

from . import tsdb

_log = logging.getLogger(__name__)

__all__ = [
	"ASN_PEER_TOP_N",
	"ASN_PREFIX",
	"GEO_PREFIX",
	"MAX_SERIES_PER_PREFIX",
	"read_window",
	"write_sample",
]

GEO_PREFIX = "geo"
ASN_PREFIX = "asn"
_METRICS = ("rx", "tx")

# By-peer series exist only for the busiest ASNs of a sample, and each prefix
# stops creating series at the cap, so the number of series stays bounded.
ASN_PEER_TOP_N = 25
MAX_SERIES_PER_PREFIX = 20_000

_KNOWN_TTL_SECONDS = 600.0
_lock = threading.Lock()
_known: dict[tuple[str, str], tuple[float, set[str]]] = {}
_cap_warned: set[tuple[str, str]] = set()


def _cache_key(tsdb_dir: Path, prefix: str) -> tuple[str, str]:
	return (str(Path(tsdb_dir).resolve()), prefix)


def _encode_peer(peer: str) -> str:
	return quote(peer, safe="")


def _batch_for(prefix: str, sample: Mapping[str, Mapping[str, Any]], at: datetime, *, peer_keys: set[str] | None) -> dict:
	"""Build ``{(series name, kind): [(at, value)]}`` for one sample; invalid names are skipped."""
	batch: dict[tuple[str, tsdb.SeriesKind], list[tuple[datetime, float]]] = {}
	for key, info in sample.items():
		if not isinstance(info, Mapping):
			continue
		try:
			for metric in _METRICS:
				batch[(tsdb.series_name(prefix, str(key), metric), tsdb.SeriesKind.GAUGE)] = [(at, float(info.get(metric) or 0))]
			if peer_keys is not None and key not in peer_keys:
				continue
			by_peer = info.get("by_peer")
			if not isinstance(by_peer, Mapping):
				continue
			for peer, data in by_peer.items():
				if not isinstance(data, Mapping):
					continue
				for metric in _METRICS:
					name = tsdb.series_name(prefix, str(key), "peer", _encode_peer(str(peer)), metric)
					batch[(name, tsdb.SeriesKind.GAUGE)] = [(at, float(data.get(metric) or 0))]
		except ValueError:
			_log.debug("GEO_SERIES skipped unusable series name for key %r", str(key)[:32])
	return batch


def _known_names(tsdb_dir: Path, prefix: str) -> set[str]:
	"""Names of the existing series of *prefix*, refreshed from the store now and then."""
	key = _cache_key(tsdb_dir, prefix)
	now = time.monotonic()
	with _lock:
		cached = _known.get(key)
		if cached is not None and now - cached[0] < _KNOWN_TTL_SECONDS:
			return cached[1]
	names = set(tsdb.list_series_ids(tsdb_dir, tsdb.Store.METRICS, prefix + "/"))
	with _lock:
		_known[key] = (now, names)
	return names


def _apply_cap(tsdb_dir: Path, prefix: str, batch: dict) -> dict:
	"""Drop series that do not exist yet once the prefix holds MAX_SERIES_PER_PREFIX."""
	known = _known_names(tsdb_dir, prefix)
	key = _cache_key(tsdb_dir, prefix)
	kept: dict = {}
	refused = 0
	with _lock:
		for item, points in batch.items():
			name = item[0]
			if name not in known:
				if len(known) >= MAX_SERIES_PER_PREFIX:
					refused += 1
					continue
				known.add(name)
			kept[item] = points
		warn = refused and key not in _cap_warned
		if warn:
			_cap_warned.add(key)
	if warn:
		_log.warning("GEO_SERIES %s series limit of %d reached; new series are dropped", prefix, MAX_SERIES_PER_PREFIX)
	return kept


def write_sample(tsdb_dir: Path, country: Mapping[str, Mapping[str, Any]], asn: Mapping[str, Mapping[str, Any]], at: datetime) -> int:
	"""Store one country/ASN delta sample in a single transaction; return accepted points.

	A failure leaves nothing stored, so a retry with a later timestamp cannot double-count.
	"""
	busiest = sorted(asn, key=lambda k: -(_num(asn[k], "rx") + _num(asn[k], "tx")))[:ASN_PEER_TOP_N]
	batch: dict = {}
	for prefix, sample, peer_keys in (
		(GEO_PREFIX, country, None),
		(ASN_PREFIX, asn, set(busiest)),
	):
		batch.update(_apply_cap(tsdb_dir, prefix, _batch_for(prefix, sample, at, peer_keys=peer_keys)))
	if not batch:
		return 0
	return tsdb.write_many(tsdb_dir, tsdb.Store.METRICS, batch)


def _num(info: Any, metric: str) -> float:
	if not isinstance(info, Mapping):
		return 0.0
	value = info.get(metric)
	return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _parse(name: str) -> tuple[str, str | None, str] | None:
	"""Split a series name into ``(key, peer or None, metric)``; ``None`` for foreign names."""
	parts = name.split("/")
	if len(parts) == 3 and parts[2] in _METRICS:
		return parts[1], None, parts[2]
	if len(parts) == 5 and parts[2] == "peer" and parts[4] in _METRICS:
		return parts[1], unquote(parts[3]), parts[4]
	return None


def read_window(
	tsdb_dir: Path,
	prefix: str,
	since: datetime,
	until: datetime,
	peer_filter: str | None,
) -> dict[str, dict[str, Any]]:
	"""Sum the window per key: ``{key: {"rx", "tx", "peers": set[str]}}``.

	Without a filter the totals come from the key series and ``peers`` holds every peer
	with traffic in the window. With a filter only that peer's series count. Keys without
	traffic are omitted. Store errors propagate.
	"""
	start = max(0, tsdb.to_us(since))
	end = tsdb.to_us(until)
	if end <= start:
		return {}
	store = tsdb.get_store(tsdb_dir, tsdb.Store.METRICS)
	bucket_us = end - start

	def total(series_id: int) -> int:
		buckets = store.aggregate(series_id, start, end, bucket_us=bucket_us, reducer=Reducer.SUM)
		return round(sum(b.value for b in buckets))

	result: dict[str, dict[str, Any]] = {}
	pairs: dict[tuple[str, str | None], dict[str, int]] = {}
	# Listed on every call: ids cached across a reset or restore would be stale.
	for name, series_id in tsdb.list_series_ids(tsdb_dir, tsdb.Store.METRICS, prefix + "/").items():
		parsed = _parse(name)
		if parsed is None:
			continue
		key, peer, metric = parsed
		if peer_filter is None or peer == peer_filter:
			pairs.setdefault((key, peer), {})[metric] = series_id
	for (key, peer), ids in pairs.items():
		rx = total(ids["rx"]) if "rx" in ids else 0
		tx = total(ids["tx"]) if "tx" in ids else 0
		if rx == 0 and tx == 0:
			continue
		entry = result.setdefault(key, {"rx": 0, "tx": 0, "peers": set()})
		if peer is None:
			entry["rx"] += rx
			entry["tx"] += tx
		else:
			entry["peers"].add(peer)
			if peer_filter is not None:
				entry["rx"] += rx
				entry["tx"] += tx
	return result
