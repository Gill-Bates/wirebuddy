#!/usr/bin/env python3
#
# app/db/sqlite_peers.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Peer read/query and allocation helpers."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import sqlite3
import time
from pathlib import Path

from .sqlite_interfaces import get_interface
from .sqlite_runtime import transaction

_log = logging.getLogger(__name__)


type LastSeenUpdate = tuple[str, int, str]
MAX_ALLOCATABLE_HOSTS = 65_536
# Tolerated clock skew between a reporting node and this server.
MAX_HANDSHAKE_SKEW_S = 300


# ---------------------------------------------------------------------------
# Peer operations (read/query)
# ---------------------------------------------------------------------------


def get_all_peers(conn: sqlite3.Connection, interface: str | None = None) -> list[sqlite3.Row]:
	"""Get all peers, optionally filtered by interface."""
	if interface:
		cur = conn.execute(
			"SELECT * FROM peers WHERE interface = ? ORDER BY name",
			(interface,),
		)
	else:
		cur = conn.execute("SELECT * FROM peers ORDER BY interface, name")
	return cur.fetchall()


def get_peer_by_public_key(conn: sqlite3.Connection, public_key: str) -> sqlite3.Row | None:
	"""Get a peer by public key."""
	cur = conn.execute("SELECT * FROM peers WHERE public_key = ?", (public_key,))
	return cur.fetchone()


def get_peer_by_id(conn: sqlite3.Connection, peer_id: int) -> sqlite3.Row | None:
	"""Get a peer by ID."""
	cur = conn.execute("SELECT * FROM peers WHERE id = ?", (peer_id,))
	return cur.fetchone()


def is_plausible_handshake(handshake_at: int, *, now: float | None = None) -> bool:
	"""Return True if *handshake_at* is positive and not beyond the skew tolerance."""
	limit = (time.time() if now is None else now) + MAX_HANDSHAKE_SKEW_S
	return 0 < handshake_at <= limit


def iter_peer_address_ips(peer_address: str | None) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
	"""Return the valid host IPs of a stored ``peer_address`` (comma-separated CIDRs).

	Empty and unparsable fragments are skipped.
	"""
	ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
	for raw_part in str(peer_address or "").split(","):
		part = raw_part.strip()
		if not part:
			continue
		try:
			ips.append(ipaddress.ip_interface(part).ip)
		except ValueError:
			continue
	return ips


def update_peers_last_seen_batch(
	conn: sqlite3.Connection,
	updates: list[LastSeenUpdate],
) -> None:
	"""Batch-persist last_client_ip and last_handshake_at for multiple peers.

	*updates* is a list of ``(client_ip, handshake_at, public_key)`` tuples.

	Monotonic on handshake_at: a roaming peer (allow_all_nodes) can be
	reported by multiple nodes concurrently, and a delayed or reordered
	update must not roll the peer back to "less recently seen" than an
	already-recorded newer observation. The IP changes only for a strictly
	newer handshake, or when none is stored yet. Handshakes beyond the clock
	skew tolerance are skipped (only that value, not the batch), and a stored
	future value is treated as unset so a correct report repairs it.
	"""
	now = time.time()
	rows = [
		{"ip": client_ip, "hs": handshake_at, "key": public_key, "limit": int(now) + MAX_HANDSHAKE_SKEW_S}
		for client_ip, handshake_at, public_key in updates
		if is_plausible_handshake(handshake_at, now=now)
	]
	if len(rows) != len(updates):
		_log.warning("PEER_HANDSHAKE_REJECTED skipped %d implausible (future or non-positive) timestamp(s)", len(updates) - len(rows))
	if not rows:
		return
	with transaction(conn):
		conn.executemany(
			"""
			UPDATE peers
			SET last_client_ip = CASE
					WHEN :hs > (CASE WHEN COALESCE(last_handshake_at, 0) > :limit THEN 0 ELSE COALESCE(last_handshake_at, 0) END)
						OR last_client_ip IS NULL OR last_client_ip = ''
					THEN :ip
					ELSE last_client_ip
				END,
				last_handshake_at = MAX(
					CASE WHEN COALESCE(last_handshake_at, 0) > :limit THEN 0 ELSE COALESCE(last_handshake_at, 0) END,
					:hs
				)
			WHERE public_key = :key
			""",
			rows,
		)


def get_cumulative_transfer(
	conn: sqlite3.Connection,
) -> dict[str, dict[str, int]]:
	"""Return cumulative transfer data keyed by public_key.

	Returns a dict of ``{public_key: {cumulative_rx, cumulative_tx, last_wg_rx, last_wg_tx}}``.
	"""
	result: dict[str, dict[str, int]] = {}
	for row in conn.execute("SELECT public_key, cumulative_rx, cumulative_tx, last_wg_rx, last_wg_tx FROM peers"):
		result[str(row["public_key"])] = {
			"cumulative_rx": int(row["cumulative_rx"] or 0),
			"cumulative_tx": int(row["cumulative_tx"] or 0),
			"last_wg_rx": int(row["last_wg_rx"] or 0),
			"last_wg_tx": int(row["last_wg_tx"] or 0),
		}
	return result


def update_cumulative_transfer_batch(
	conn: sqlite3.Connection,
	updates: list[tuple[int, int, int, int, str]],
) -> None:
	"""Batch-persist cumulative transfer counters for peers.

	*updates* is a list of ``(cumulative_rx, cumulative_tx, last_wg_rx, last_wg_tx, public_key)`` tuples.
	"""
	if not updates:
		return
	with transaction(conn):
		conn.executemany(
			"UPDATE peers SET cumulative_rx = ?, cumulative_tx = ?, last_wg_rx = ?, last_wg_tx = ? WHERE public_key = ?",
			updates,
		)


def reset_peer_logs(conn: sqlite3.Connection) -> int:
	"""Reset all peer connection-tracking data.

	Clears last_client_ip, last_handshake_at, and cumulative transfer counters
	for every peer.  Returns the number of peers affected.
	"""
	with transaction(conn):
		cur = conn.execute(
			"UPDATE peers SET last_client_ip = NULL, last_handshake_at = 0, cumulative_rx = 0, cumulative_tx = 0, last_wg_rx = 0, last_wg_tx = 0"
		)
	count = cur.rowcount
	_log.info("PEER_LOGS_RESET affected %d peer(s)", count)
	return count


def get_peer_metrics_stats(conn: sqlite3.Connection) -> dict[str, int | str]:
	"""Return aggregate peer metrics for the stats API."""
	row = conn.execute(
		"SELECT COUNT(*) AS total, "
		"SUM(CASE WHEN last_handshake_at > 0 THEN 1 ELSE 0 END) AS with_handshake, "
		"SUM(cumulative_rx + cumulative_tx) AS total_transfer "
		"FROM peers"
	).fetchone()
	db_row = conn.execute("SELECT * FROM pragma_database_list WHERE name = 'main'").fetchone()
	db_path = ""
	if db_row and len(db_row) >= 3 and db_row[2]:
		db_path = str(db_row[2])

	size_bytes = 0
	if db_path:
		with contextlib.suppress(OSError, ValueError):
			size_bytes = Path(db_path).stat().st_size

	return {
		"total_peers": int(row[0] or 0),
		"peers_with_handshake": int(row[1] or 0),
		"total_transfer_bytes": int(row[2] or 0),
		"storage_type": "sqlite",
		# Return basename only to avoid leaking absolute filesystem layout.
		"path": Path(db_path).name if db_path else "peers.db",
		"full_path": Path(db_path).name if db_path else "peers.db",
		"size_bytes": size_bytes,
	}


def allocate_peer_ip(conn: sqlite3.Connection, interface_name: str) -> str | None:
	"""Allocate the next available dual-stack IP address for a peer.

	Returns:
		The address string (e.g. "10.13.13.2/32, fd13:13:13::2/128"), or None
		if no address can be allocated: unknown interface, invalid interface
		IPv4 address, IPv4 pool larger than ``MAX_ALLOCATABLE_HOSTS``, or pool
		exhausted.

	Note:
		Selection is not a reservation. To make it one, call this inside the
		same ``BEGIN IMMEDIATE`` transaction as the peer insert (see
		``create_peer(allocate_address=True)``); the unique index on
		(peer_address, interface) is only the last line of defence.
	"""
	if not conn.in_transaction:
		_log.warning("allocate_peer_ip called without an active transaction; use transaction(conn, immediate=True) to reduce allocation races")

	iface = get_interface(conn, interface_name)
	if not iface:
		return None

	# Parse IPv4 subnet
	try:
		ipv4_iface = ipaddress.ip_interface(iface["address"].strip())
		ipv4_network = ipv4_iface.network
		ipv4_server = ipv4_iface.ip
	except ValueError as e:
		_log.error("Invalid interface IPv4 address %s: %s", iface["address"], e)
		return None
	if ipv4_network.num_addresses > MAX_ALLOCATABLE_HOSTS:
		_log.error(
			"Refusing peer allocation for interface=%s with oversized IPv4 pool %s (%d addresses)",
			interface_name,
			ipv4_network,
			ipv4_network.num_addresses,
		)
		return None

	# Parse IPv6 subnet (optional)
	ipv6_network = None
	ipv6_server = None
	if iface["address6"]:
		try:
			ipv6_iface = ipaddress.ip_interface(iface["address6"].strip())
			ipv6_network = ipv6_iface.network
			ipv6_server = ipv6_iface.ip
		except ValueError:
			_log.warning("Invalid interface IPv6 address %s, skipping", iface["address6"])

	# Collect already-used IPs from existing peers
	cur = conn.execute(
		"SELECT peer_address FROM peers WHERE interface = ? AND peer_address IS NOT NULL",
		(interface_name,),
	)
	used_v4: set[ipaddress.IPv4Address] = {ipv4_server}
	used_v6: set[ipaddress.IPv6Address] = set()
	if ipv6_server:
		used_v6.add(ipv6_server)

	for row in cur.fetchall():
		for used_ip in iter_peer_address_ips(row["peer_address"]):
			if isinstance(used_ip, ipaddress.IPv4Address):
				used_v4.add(used_ip)
			else:
				used_v6.add(used_ip)
	# Find next free IPv4
	next_v4 = None
	for ip in ipv4_network.hosts():
		if ip not in used_v4:
			next_v4 = ip
			break

	if next_v4 is None:
		return None  # Pool exhausted

	# Find matching IPv6 (mirror host part from IPv4)
	result = f"{next_v4}/32"
	if ipv6_network:
		# Use same host offset for IPv6
		v4_offset = int(next_v4) - int(ipv4_network.network_address)
		next_v6 = ipv6_network.network_address + v4_offset
		if next_v6 not in used_v6 and next_v6 in ipv6_network:
			result += f", {next_v6}/128"
		else:
			_log.warning(
				"Skipping IPv6 peer address for interface=%s (candidate=%s, in_network=%s, used=%s); allocating IPv4-only",
				interface_name,
				next_v6,
				next_v6 in ipv6_network,
				next_v6 in used_v6,
			)

	return result


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
	"""Return True if *table* contains *column* in the current schema.

	Delegates to the canonical _get_columns from sqlite_schema to avoid
	duplicating PRAGMA table_info introspection logic.
	"""
	from .sqlite_schema import _get_columns

	return column in _get_columns(conn, table)


def get_dns_logging_disabled_ips(conn: sqlite3.Connection) -> set[str]:
	"""Return set of peer VPN IP addresses that have DNS logging disabled.

	Extracts pure IP addresses (without CIDR prefix) from peer_address field
	for all peers where dns_logging_enabled = 0.

	Returns:
		Set of IP address strings (e.g., {"10.13.13.2", "fd13:13:13::2"})
	"""
	# Backward compatibility with old schema versions.
	if not _has_column(conn, "peers", "dns_logging_enabled"):
		return set()

	cur = conn.execute("SELECT peer_address FROM peers WHERE dns_logging_enabled = 0 AND peer_address IS NOT NULL")

	disabled_ips: set[str] = set()
	for row in cur.fetchall():
		disabled_ips.update(str(ip) for ip in iter_peer_address_ips(row["peer_address"]))
	return disabled_ips
