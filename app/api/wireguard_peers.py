#!/usr/bin/env python3
#
# app/api/wireguard_peers.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WireGuard peer management API routes."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import sqlite3
import weakref
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import Path as FastAPIPath
from starlette.concurrency import run_in_threadpool

from ..db import tsdb
from ..db.sqlite_nodes import (
	get_all_nodes,
	get_all_tunnel_peer_ids,
	get_node,
	get_tunnel_peer_allowed_ips,
	get_tunnel_peer_info,
	update_tunnel_peer_allowed_ips,
)
from ..db.sqlite_peers import (
	get_all_peers,
	get_peer_by_id,
	get_peer_by_public_key,
)
from ..db.sqlite_peers_mutations import (
	PeerPoolExhaustedError,
)
from ..db.sqlite_peers_mutations import (
	create_peer as db_create_peer,
)
from ..db.sqlite_peers_mutations import (
	delete_peer as db_delete_peer,
)
from ..db.sqlite_peers_mutations import (
	update_peer as db_update_peer,
)
from ..db.sqlite_runtime import (
	UNSET,
)
from ..db.sqlite_settings import (
	get_dns_blocklist_enabled,
	get_dns_custom_rules,
	get_enabled_blocklists,
	get_setting,
	set_dns_custom_rules,
)
from ..dns.custom_rules import (
	normalize_client_scope,
)
from ..dns.custom_rules import (
	parse_rules as parse_custom_rules,
)
from ..models.peers import PeerCreate, PeerPublic, PeerUpdate
from ..tasks.db_inputs import should_unbound_run_sync
from ..utils import config
from ..utils.config import WG_CONFIG_PATH
from ..utils.deps import get_config, get_conn, get_tsdb_dir
from ..utils.rate_limit import RATE_LIMIT_HEAVY, rate_limit
from ..utils.time import utcnow
from ..utils.vault import decrypt as vault_decrypt
from ..utils.vault import encrypt as vault_encrypt
from .auth import get_current_user, require_admin
from .response import OkResponse
from .wireguard_config import ConfigWriteError, sync_interface_config
from .wireguard_isolation import (
	IsolationResult,
	apply_client_isolation_runtime,
	shutdown_interface_fail_closed,
)
from .wireguard_stats_geo import invalidate_peers_enriched_cache
from .wireguard_utils import (
	effective_use_adblocker,
	filter_peer_blocklist_ids,
	generate_keypair,
	get_enabled_blocklist_ids,
	parse_blocklist_ids,
	run_wg_command,
	safe_row_get,
	validate_keypair,
	wg_set_peer_with_psk,
)

_log = logging.getLogger(__name__)

router = APIRouter(tags=["wireguard"])

__all__ = ["regenerate_all_peer_tags", "router"]

WG_BIN = "wg"


def regenerate_all_peer_tags(conn: sqlite3.Connection) -> None:
	"""Regenerate Unbound peer-tags.conf for per-peer blocklist filtering.

	The single implementation for every trigger (peer edits, the DNS blocklist
	toggle, startup, the DNS runtime service). While the global ad-blocker is
	disabled the file is written empty, which also suspends the custom-rules
	tag, so the result does not depend on which of those ran last.

	Raises:
	        Exception: If peer tag generation fails (caller should handle).
	"""
	from ..dns import unbound as _unbound

	if not get_dns_blocklist_enabled(conn):
		_unbound.write_peer_tags([])
		_log.debug("DNS peer tags cleared (ad-blocker disabled globally)")
		return

	enabled_blocklist_ids = get_enabled_blocklist_ids(conn)
	peers = get_all_peers(conn)
	peer_list = []

	for row in peers:
		blocklist_ids = parse_blocklist_ids(row["blocklist_ids"])
		# Resolve effective blocklists
		if blocklist_ids is None:
			effective_ids = list(enabled_blocklist_ids)
		else:
			filtered = filter_peer_blocklist_ids(blocklist_ids, enabled_blocklist_ids)
			effective_ids = filtered or []

		peer_list.append(
			{
				"peer_address": row["peer_address"],
				"use_adblocker": effective_use_adblocker(row["use_adblocker"]),
				"blocklist_ids": effective_ids,
			}
		)

	_unbound.write_peer_tags(peer_list)
	_log.debug("DNS peer tags regenerated for %d peers", len(peer_list))


def _row_to_public(row: sqlite3.Row, enabled_blocklist_ids: list[str]) -> PeerPublic:
	"""Convert a SQLite peer row into the public response model."""
	blocklist_ids = parse_blocklist_ids(row["blocklist_ids"])
	if blocklist_ids is not None:
		blocklist_ids = filter_peer_blocklist_ids(blocklist_ids, enabled_blocklist_ids) or []

	return PeerPublic(
		id=row["id"],
		public_key=row["public_key"],
		name=row["name"],
		allowed_ips=row["allowed_ips"],
		allowed_ips_mode=safe_row_get(row, "allowed_ips_mode", "full"),
		peer_address=row["peer_address"],
		endpoint=row["endpoint"],
		interface=row["interface"],
		node_id=safe_row_get(row, "node_id"),
		allow_all_nodes=bool(safe_row_get(row, "allow_all_nodes", False)),
		is_enabled=bool(row["is_enabled"]),
		use_adblocker=effective_use_adblocker(row["use_adblocker"]),
		dns_logging_enabled=bool(safe_row_get(row, "dns_logging_enabled", True)),
		blocklist_ids=blocklist_ids,
		client_isolation=bool(safe_row_get(row, "client_isolation", False)),
		created_at=row["created_at"],
		updated_at=row["updated_at"],
	)


async def _bump_and_notify_node(conn: sqlite3.Connection, node_id: str) -> None:
	"""Bump node config version and notify via SSE for instant push.

	This combines the DB update with the SSE notification to ensure
	nodes receive configuration changes immediately instead of waiting
	for the next polling interval.
	"""
	from ..db.sqlite_nodes import bump_node_config_version
	from ..node import notifier as node_notifier

	new_version = await run_in_threadpool(bump_node_config_version, conn, node_id)
	await node_notifier.notify_config_changed(node_id, new_version)


async def _wg_add_peer_runtime(
	interface: str,
	public_key: str,
	peer_address: str,
	encrypted_psk: str | None,
	secret_key: str,
) -> None:
	"""Add a peer to WireGuard runtime, handling PSK decryption if needed.

	Raises:
	        HTTPException(503): If PSK decryption fails (key mismatch) or the
	                ``wg set`` command returns a non-zero exit code.
	"""
	if encrypted_psk:
		try:
			psk_plain = vault_decrypt(encrypted_psk, secret_key)
		except Exception as e:
			_log.error("KEY_MISMATCH: Cannot decrypt PSK for peer %s: %s", public_key[:8], e)
			raise HTTPException(
				status_code=503,
				detail="Cannot decrypt peer configuration. WIREBUDDY_SECRET_KEY does not match the database encryption key.",
			)
		code, _, stderr = await wg_set_peer_with_psk(interface, public_key, peer_address, psk_plain)
	else:
		code, _, stderr = await run_wg_command(WG_BIN, "set", interface, "peer", public_key, "allowed-ips", peer_address)
	if code != 0:
		_log.warning(
			"WG_PEER_ADD_FAILED peer=%s iface=%s: %s",
			public_key[:8],
			interface,
			stderr.strip(),
		)
		raise HTTPException(
			status_code=503,
			detail="Failed to update peer in WireGuard runtime",
		)


async def _sync_tunnel_peer_allowed_ips(conn: sqlite3.Connection, node_id: str) -> None:
	"""Update tunnel peer's allowed-ips on master to include all node peer addresses.

	This allows the master to accept DNS traffic from peers connected to the node,
	enabling proper DNS logging with real client IPs instead of the node's IP.
	"""
	node = await run_in_threadpool(get_node, conn, node_id)
	if not node or not node["tunnel_peer_id"]:
		return

	await run_in_threadpool(update_tunnel_peer_allowed_ips, conn, node_id)

	# Sync to live WireGuard config
	new_allowed_ips = await run_in_threadpool(get_tunnel_peer_allowed_ips, conn, node_id)
	if not new_allowed_ips:
		return

	# Get the tunnel peer's public key via DB layer
	tunnel_peer = await run_in_threadpool(get_tunnel_peer_info, conn, node["tunnel_peer_id"])
	if not tunnel_peer:
		return

	code, _, stderr = await run_wg_command(
		WG_BIN,
		"set",
		tunnel_peer["interface"],
		"peer",
		tunnel_peer["public_key"],
		"allowed-ips",
		new_allowed_ips,
	)
	if code != 0:
		_log.warning(
			"Failed to update tunnel peer allowed-ips for node=%s: %s",
			node_id,
			stderr.strip(),
		)
	else:
		_log.info(
			"Updated tunnel peer WireGuard allowed-ips for node=%s: %s",
			node_id,
			new_allowed_ips,
		)


async def _sync_master_path_then_notify_node(conn: sqlite3.Connection, node_id: str) -> None:
	"""Prepare the master-side tunnel path before activating config on the node.

	For remote peers, the master must already accept the peer source IPs on the
	node tunnel before the node starts serving those peers. Otherwise early DNS
	queries can time out until the tunnel peer catches up.
	"""
	await _sync_tunnel_peer_allowed_ips(conn, node_id)
	await _bump_and_notify_node(conn, node_id)


async def _notify_all_nodes(conn: sqlite3.Connection) -> None:
	"""Notify all nodes about configuration changes (used for allow_all_nodes peers).

	When a peer has allow_all_nodes=True, all nodes need to be notified about changes
	since they all serve this peer.
	"""
	all_nodes = await run_in_threadpool(get_all_nodes, conn)
	for node in all_nodes:
		try:
			await _sync_master_path_then_notify_node(conn, node["id"])
		except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
			_log.warning("Failed to notify node %s for allow_all_nodes peer: %s", node["id"], exc)


async def _apply_isolation(interface: str, conn: sqlite3.Connection) -> IsolationResult:
	"""Apply client isolation, reporting an exception as a failed result."""
	try:
		return await apply_client_isolation_runtime(interface, conn)
	except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
		_log.exception("CLIENT_ISO apply failed interface=%s", interface)
		return IsolationResult(errors=[str(exc)])


async def _sync_config(interface: str, conn: sqlite3.Connection, secret_key: str) -> HTTPException | None:
	"""Rewrite the interface config, returning a write failure instead of raising it."""
	try:
		await run_in_threadpool(sync_interface_config, WG_CONFIG_PATH, interface, conn, pepper=secret_key)
	except ConfigWriteError as exc:
		_log.error("CONFIG_SYNC_FAILED_AFTER_DB_CHANGE interface=%s: %s", interface, exc)
		return HTTPException(status_code=500, detail="Failed to write the WireGuard config file")
	return None


async def _safe_regenerate_peer_tags(conn: sqlite3.Connection) -> None:
	"""Regenerate peer tags and only log on failure."""
	try:
		await run_in_threadpool(regenerate_all_peer_tags, conn)
	except sqlite3.Error, OSError, ValueError, RuntimeError:
		_log.exception("PEER_TAGS_REGEN_FAILED — DNS filtering may be stale")


async def _assert_not_tunnel_peer(conn: sqlite3.Connection, peer_id: int, *, action: str) -> None:
	"""Reject user edits/deletes for node tunnel peers managed by WireBuddy."""
	tunnel_peer_ids = await run_in_threadpool(get_all_tunnel_peer_ids, conn)
	if peer_id in tunnel_peer_ids:
		raise HTTPException(
			status_code=403,
			detail=f"Cannot {action} node tunnel peer. This peer is managed by the node system.",
		)


async def _peer_absent_from_runtime(interface: str, public_key: str) -> bool | None:
	"""Report whether the peer is provably not in the WireGuard runtime.

	True: interface not listed (down/missing) or peer not listed. False: peer still listed.
	None: the runtime state could not be determined.
	"""
	code, stdout, _ = await run_wg_command(WG_BIN, "show", "interfaces")
	if code != 0:
		return None
	if interface not in stdout.split():
		return True
	code, stdout, _ = await run_wg_command(WG_BIN, "show", interface, "peers")
	if code != 0:
		return None
	return public_key not in stdout.split()


async def _rollback_peer_create(interface: str, public_key: str, peer_id: int) -> bool:
	"""Remove the WireGuard runtime entry of a local peer after a failed create.

	Returns True when the peer is provably absent from the runtime, so the
	caller may delete the DB row. Returns False only when the runtime may still
	hold the peer (remove failed and the state is live or unknown); the caller
	then keeps the row and its reserved address.
	"""
	code, _, stderr = await run_wg_command(WG_BIN, "set", interface, "peer", public_key, "remove")
	if code == 0:
		return True
	absent = await _peer_absent_from_runtime(interface, public_key)
	if absent:
		_log.warning(
			"WG_ROLLBACK_REMOVE_FAILED_PEER_ABSENT interface=%s peer_id=%s peer=%s code=%d",
			interface,
			peer_id,
			public_key[:8],
			code,
		)
		return True
	_log.error(
		"WG_ROLLBACK_REMOVE_FAILED interface=%s peer_id=%s peer=%s code=%d runtime=%s stderr=%s; keeping DB row",
		interface,
		peer_id,
		public_key[:8],
		code,
		"present" if absent is False else "unknown",
		stderr.strip(),
	)
	return False


async def _remove_peer_from_runtime(interface: str, public_key: str) -> tuple[bool, str]:
	"""Remove a peer from the runtime; succeed too when it is provably not there."""
	code, _, stderr = await run_wg_command(WG_BIN, "set", interface, "peer", public_key, "remove")
	if code == 0 or await _peer_absent_from_runtime(interface, public_key):
		return True, ""
	return False, stderr.strip()


def _extract_peer_client_scopes(peer_address: str | None) -> set[str]:
	"""Extract canonical client scopes from a peer address field."""
	if not peer_address:
		return set()

	scopes: set[str] = set()
	for part in str(peer_address).split(","):
		candidate = part.strip()
		if not candidate:
			continue
		with contextlib.suppress(ValueError):
			scopes.add(normalize_client_scope(candidate))
		with contextlib.suppress(ValueError):
			scopes.add(normalize_client_scope(str(ipaddress.ip_interface(candidate).ip)))

	return scopes


async def _cleanup_peer_custom_dns_rules(conn: sqlite3.Connection, peer_address: str | None) -> int:
	"""Remove client-scoped custom DNS rules belonging to a peer.

	Returns:
	        Number of removed rule lines.
	"""
	client_scopes = _extract_peer_client_scopes(peer_address)
	if not client_scopes:
		return 0

	rules_text = await run_in_threadpool(get_dns_custom_rules, conn)
	if not rules_text.strip():
		return 0

	parsed_rules, _ = parse_custom_rules(rules_text)
	removable_raw = {rule.raw.strip().lower() for rule in parsed_rules if rule.client_scope is not None and rule.client_scope in client_scopes}
	if not removable_raw:
		return 0

	removed = 0
	filtered_lines: list[str] = []
	for line in rules_text.splitlines():
		stripped = line.strip()
		if stripped and stripped.lower() in removable_raw:
			removed += 1
			continue
		filtered_lines.append(line)

	updated_rules = "\n".join(filtered_lines)
	if updated_rules and not updated_rules.endswith("\n"):
		updated_rules += "\n"

	await run_in_threadpool(set_dns_custom_rules, conn, updated_rules)

	try:
		from ..dns import unbound as _unbound

		urls = await run_in_threadpool(get_enabled_blocklists, conn)
		count = (await _unbound.update_blocklists(urls, custom_rules_text=updated_rules)).count
		# restart() also starts a stopped service, so a disabled one is left alone.
		reloaded = False
		if await run_in_threadpool(should_unbound_run_sync, config.get_config().db_path):
			reloaded, _ = await _unbound.restart()
		_log.info(
			"PEER_DELETE cleaned %d client-scoped custom DNS rules (reloaded=%s, domains=%d)",
			removed,
			reloaded,
			count,
		)
	except sqlite3.Error, OSError, ValueError, RuntimeError:
		_log.exception("PEER_DELETE removed custom DNS rules but failed to rebuild DNS artifacts")

	return removed


@router.get("/peers", response_model=OkResponse[list[PeerPublic]])
async def list_peers(
	interface: str | None = None,
	conn: sqlite3.Connection = Depends(get_conn),
	_: sqlite3.Row = Depends(get_current_user),
):
	"""List all peers."""
	enabled_blocklist_ids = await run_in_threadpool(get_enabled_blocklist_ids, conn)
	rows = await run_in_threadpool(get_all_peers, conn, interface)
	data = [_row_to_public(row, enabled_blocklist_ids) for row in rows]
	return OkResponse[list[PeerPublic]](data=data)


_PEER_CREATE_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()


def _peer_create_lock() -> asyncio.Lock:
	"""Return the peer-create lock of the running event loop.

	Creation checks the public key, inserts the row (address reserved in the
	same immediate transaction) and runs ``wg set`` across several awaits;
	without serialization a losing request's rollback would remove the peer a
	concurrent request just stored. Process-local: the control plane is a single
	worker holding the ``.application.lock`` flock (``main.py``).
	"""
	loop = asyncio.get_running_loop()
	lock = _PEER_CREATE_LOCKS.get(loop)
	if lock is None:
		lock = _PEER_CREATE_LOCKS[loop] = asyncio.Lock()
	return lock


async def _resolve_global_psk(conn: sqlite3.Connection, secret_key: str) -> str | None:
	"""Return the decrypted global PSK, or None when PSK use is off or unset.

	A stored PSK that cannot be decrypted aborts creation: silently creating the
	peer without the PSK would weaken the configured policy.
	"""
	use_psk_setting = await run_in_threadpool(get_setting, conn, "wg_use_psk", "1")  # Default: enabled
	if not (use_psk_setting and use_psk_setting.lower() in ("true", "1", "yes")):
		return None
	global_psk_encrypted = await run_in_threadpool(get_setting, conn, "wg_global_psk")
	if not global_psk_encrypted:
		_log.debug("PEER_CREATE wg_use_psk enabled but no global PSK configured")
		return None
	try:
		return vault_decrypt(global_psk_encrypted, secret_key)
	except Exception as e:
		_log.error("PEER_CREATE failed to decrypt global PSK: %s", e)
		raise HTTPException(
			status_code=500,
			detail="Global PSK could not be decrypted; check the PSK setting",
		) from e


@router.post(
	"/peers",
	status_code=201,
	response_model=OkResponse[PeerPublic],
	dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))],
)
async def create_peer(
	request: Request,
	payload: PeerCreate,
	conn: sqlite3.Connection = Depends(get_conn),
	tsdb_dir: Path = Depends(get_tsdb_dir),
	_: sqlite3.Row = Depends(require_admin),
):
	"""Create a peer (runs one at a time, see ``_peer_create_lock``)."""
	async with _peer_create_lock():
		return await _create_peer_locked(request, payload, conn, tsdb_dir)


async def _create_peer_locked(request: Request, payload: PeerCreate, conn: sqlite3.Connection, tsdb_dir: Path):
	"""Create a new peer.

	DB-first: the address is allocated and the row inserted in one immediate
	transaction (the reservation), then the peer is added to WireGuard. A failed
	``wg set`` deletes the row again once the peer is provably absent from the
	runtime; if that cannot be shown, the row and its address stay reserved.
	"""
	cfg = get_config(request)
	enabled_blocklist_ids = await run_in_threadpool(get_enabled_blocklist_ids, conn)

	# 0. Verify WireGuard server FQDN is configured (required for peer config generation)
	wg_fqdn = await run_in_threadpool(get_setting, conn, "wg_fqdn")
	if not wg_fqdn or wg_fqdn.strip() in ("", "vpn.example.com"):
		raise HTTPException(
			status_code=400,
			detail="Server FQDN/IP not configured. Please set 'Server FQDN / IP' in Settings → WireGuard before creating peers.",
		)

	# 1. Verify interface exists and is active (skip for remote node peers)
	if not payload.node_id:
		code, _, stderr = await run_wg_command(WG_BIN, "show", payload.interface)
		if code != 0:
			raise HTTPException(
				status_code=400,
				detail=f"Interface '{payload.interface}' is not active. Bring it up first.",
			)

	# 2. Generate or validate keypair
	private_key = payload.private_key
	public_key = payload.public_key

	if private_key and public_key:
		# Validate user-supplied keys
		await validate_keypair(private_key, public_key)
	elif private_key or public_key:
		raise HTTPException(
			status_code=422,
			detail="Provide both private and public key, or neither",
		)
	else:
		# Generate keypair
		private_key, public_key = await generate_keypair()

	# 3. Preshared key: the payload's, else the global PSK (see _resolve_global_psk)
	preshared_key = payload.preshared_key or await _resolve_global_psk(conn, cfg.secret_key)

	# 4. Check if peer already exists in DB
	existing = await run_in_threadpool(get_peer_by_public_key, conn, public_key)
	if existing:
		raise HTTPException(status_code=409, detail="Peer with this public key already exists")

	# 4b. If assigned to a remote node, skip local WireGuard — store in DB only
	is_remote = bool(payload.node_id)
	if is_remote:
		node = await run_in_threadpool(get_node, conn, payload.node_id)
		if not node:
			raise HTTPException(status_code=404, detail=f"Node '{payload.node_id}' not found")

	# Encrypt private_key and preshared_key before storage
	private_key_encrypted = vault_encrypt(private_key, cfg.secret_key)
	preshared_key_encrypted = vault_encrypt(preshared_key, cfg.secret_key) if preshared_key else None

	# 5. Reserve the address and store the peer in one immediate transaction, then
	#    add it to the WireGuard runtime. The committed row is the reservation, so
	#    the SQLite write lock is not held while `wg` runs.
	try:
		peer_id = await run_in_threadpool(
			db_create_peer,
			conn,
			public_key=public_key,
			private_key=private_key_encrypted,
			preshared_key=preshared_key_encrypted,
			allowed_ips=payload.allowed_ips,
			allowed_ips_mode=payload.allowed_ips_mode,
			allocate_address=True,
			name=payload.name,
			endpoint=payload.endpoint,
			interface=payload.interface,
			use_adblocker=payload.use_adblocker,
			dns_logging_enabled=payload.dns_logging_enabled,
			blocklist_ids=filter_peer_blocklist_ids(payload.blocklist_ids, enabled_blocklist_ids),
			client_isolation=payload.client_isolation,
			node_id=payload.node_id,
			allow_all_nodes=payload.allow_all_nodes,
		)
	except PeerPoolExhaustedError as e:
		_log.warning("PEER_POOL_EXHAUSTED interface=%s: %s", payload.interface, e)
		raise HTTPException(status_code=409, detail="No free peer address available on this interface")
	except ValueError as e:
		detail = str(e)
		raise HTTPException(status_code=409 if "already exists" in detail else 422, detail=detail)
	except sqlite3.IntegrityError as e:
		_log.error("DB_INTEGRITY_ERROR: %s", e)
		raise HTTPException(
			status_code=409,
			detail="Peer already exists or conflicts with existing data",
		)
	except Exception as e:
		_log.error("DB_INSERT_FAILED: %s", e)
		raise HTTPException(status_code=500, detail="Failed to store peer in database")
	created = await run_in_threadpool(get_peer_by_id, conn, peer_id)
	peer_address = str(created["peer_address"])
	# Add peer to local WireGuard (skip for remote nodes)
	if not is_remote:
		if preshared_key:
			code, _, stderr = await wg_set_peer_with_psk(payload.interface, public_key, peer_address, preshared_key)
		else:
			code, _, stderr = await run_wg_command(
				WG_BIN,
				"set",
				payload.interface,
				"peer",
				public_key,
				"allowed-ips",
				peer_address,
			)
		if code != 0:
			err = stderr.strip()
			_log.error(
				"WG_SET_FAILED interface=%s code=%d stderr=%s",
				payload.interface,
				code,
				err,
			)
			if await _rollback_peer_create(payload.interface, public_key, peer_id):
				await run_in_threadpool(db_delete_peer, conn, peer_id)
			raise HTTPException(
				status_code=500,
				detail="Failed to add peer to WireGuard; see server log",
			)

	# 6. Post-create synchronization
	if is_remote:
		# For remote peers: bump node config version and notify via SSE
		try:
			await _sync_master_path_then_notify_node(conn, payload.node_id)
		except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
			_log.warning("Failed to bump/notify config for node %s: %s", payload.node_id, exc)
		# Remote peers also need tags since their DNS queries arrive at master via tunnel.
		await _safe_regenerate_peer_tags(conn)
	else:
		# Local and roaming peers: both live on the master, so sync WG config and apply isolation rules
		try:
			await run_in_threadpool(
				sync_interface_config,
				WG_CONFIG_PATH,
				payload.interface,
				conn,
				pepper=cfg.secret_key,
			)
			isolation = await apply_client_isolation_runtime(payload.interface, conn)
			if isolation.failed:
				# Fail closed: raise inside the try so the rollback below removes
				# the half-created peer from WG and the DB.
				raise RuntimeError("Client isolation could not be applied")

			# Seed the counter series so the peer has a baseline right after creation.
			try:
				seeded_at = utcnow()
				await run_in_threadpool(
					tsdb.write_many,
					tsdb_dir,
					tsdb.Store.METRICS,
					{(tsdb.peer_series_name(public_key, metric), tsdb.SeriesKind.COUNTER): [(seeded_at, 0)] for metric in ("rx_bytes", "tx_bytes")},
				)
			except Exception as exc:
				_log.warning("TSDB_SEED_FAILED peer=%s: %s", public_key[:8], exc)

			# Keep non-fatal: peer creation succeeds even if tag regeneration fails.
			await _safe_regenerate_peer_tags(conn)

		except (
			sqlite3.Error,
			OSError,
			ValueError,
			RuntimeError,
			ConfigWriteError,
		) as exc:
			# Rollback: remove from WG and DB
			_log.error("Post-create sync failed; rolling back peer %s: %s", public_key[:8], exc)
			if await _rollback_peer_create(payload.interface, public_key, peer_id):
				await run_in_threadpool(db_delete_peer, conn, peer_id)
				# The config file may already list the peer; rewrite it so wg-quick cannot revive it.
				try:
					await run_in_threadpool(sync_interface_config, WG_CONFIG_PATH, payload.interface, conn, pepper=cfg.secret_key)
				except (sqlite3.Error, OSError, ValueError, RuntimeError, ConfigWriteError) as resync_exc:
					_log.error("Config resync after peer rollback failed for %s: %s", payload.interface, resync_exc)
				detail = "Peer created but config sync failed; rolled back"
			else:
				detail = "Peer creation failed; cleanup incomplete, see server log"
			raise HTTPException(status_code=500, detail=detail)

		if payload.allow_all_nodes:
			# Roaming peer: every node serves it, so all of them must pick it up.
			await _notify_all_nodes(conn)

	peer = await run_in_threadpool(get_peer_by_public_key, conn, public_key)
	_log.info(
		"PEER_CREATED public_key=%s... interface=%s peer_address=%s",
		public_key[:8],
		payload.interface,
		peer_address,
	)
	invalidate_peers_enriched_cache()

	peer_data = _row_to_public(peer, enabled_blocklist_ids)
	return OkResponse[PeerPublic](data=peer_data)


@router.get("/peers/{peer_id}", response_model=OkResponse[PeerPublic])
async def get_peer(
	peer_id: Annotated[int, FastAPIPath(gt=0)],
	conn: sqlite3.Connection = Depends(get_conn),
	_: sqlite3.Row = Depends(get_current_user),
):
	"""Get a peer by ID."""
	enabled_blocklist_ids = await run_in_threadpool(get_enabled_blocklist_ids, conn)
	peer = await run_in_threadpool(get_peer_by_id, conn, peer_id)
	if not peer:
		raise HTTPException(status_code=404, detail="Peer not found")
	return OkResponse[PeerPublic](data=_row_to_public(peer, enabled_blocklist_ids))


@router.patch(
	"/peers/{peer_id}",
	response_model=OkResponse[PeerPublic],
	dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))],
)
async def update_peer(
	request: Request,
	peer_id: Annotated[int, FastAPIPath(gt=0)],
	payload: PeerUpdate,
	conn: sqlite3.Connection = Depends(get_conn),
	_: sqlite3.Row = Depends(require_admin),
):
	"""Update a peer."""
	cfg = get_config(request)
	peer = await run_in_threadpool(get_peer_by_id, conn, peer_id)
	if not peer:
		raise HTTPException(status_code=404, detail="Peer not found")

	# Protect node tunnel peers from modification.
	await _assert_not_tunnel_peer(conn, peer_id, action="modify")

	public_key = peer["public_key"]
	interface_name = peer["interface"]
	fields_set = payload.model_fields_set
	enabled_blocklist_ids = await run_in_threadpool(get_enabled_blocklist_ids, conn)
	old_node_id = safe_row_get(peer, "node_id")
	old_is_remote = bool(old_node_id)
	old_is_enabled = bool(peer["is_enabled"])
	old_allow_all_nodes = bool(safe_row_get(peer, "allow_all_nodes", False))

	def _val_or_unset(field: str):
		return getattr(payload, field) if field in fields_set else UNSET

	blocklist_ids_update = UNSET
	if "blocklist_ids" in fields_set:
		blocklist_ids_update = filter_peer_blocklist_ids(payload.blocklist_ids, enabled_blocklist_ids)

	node_id_update = _val_or_unset("node_id")
	new_node_id = old_node_id if node_id_update is UNSET else node_id_update
	new_is_remote = bool(new_node_id)
	if "node_id" in fields_set and payload.node_id:
		node = await run_in_threadpool(get_node, conn, payload.node_id)
		if not node:
			raise HTTPException(status_code=404, detail=f"Node '{payload.node_id}' not found")

	try:
		await run_in_threadpool(
			db_update_peer,
			conn,
			peer_id,
			name=_val_or_unset("name"),
			allowed_ips=_val_or_unset("allowed_ips"),
			allowed_ips_mode=_val_or_unset("allowed_ips_mode"),
			endpoint=_val_or_unset("endpoint"),
			is_enabled=_val_or_unset("is_enabled"),
			use_adblocker=_val_or_unset("use_adblocker"),
			dns_logging_enabled=_val_or_unset("dns_logging_enabled"),
			blocklist_ids=blocklist_ids_update,
			client_isolation=_val_or_unset("client_isolation"),
			node_id=node_id_update,
			allow_all_nodes=_val_or_unset("allow_all_nodes"),
		)
	except ValueError as e:
		raise HTTPException(status_code=422, detail=str(e))

	updated = await run_in_threadpool(get_peer_by_id, conn, peer_id)
	peer_enabled = bool(updated["is_enabled"])
	peer_address = updated["peer_address"]

	async def _restore_runtime_fields() -> None:
		"""Roll back the runtime-coupled DB columns to their pre-update values.

		Keeps DB and WireGuard runtime consistent when a required ``wg set``
		mutation fails after the row was already written.
		"""
		restore_node_id = old_node_id if "node_id" in fields_set else UNSET
		restore_is_enabled = old_is_enabled if "is_enabled" in fields_set else UNSET
		# Restored too: no node learns of a failed roaming change, and isolation must stay valid with it.
		restore_roaming = old_allow_all_nodes if "allow_all_nodes" in fields_set else UNSET
		restore_isolation = bool(safe_row_get(peer, "client_isolation", False)) if "client_isolation" in fields_set else UNSET
		if restore_node_id is UNSET and restore_is_enabled is UNSET:
			return
		try:
			await run_in_threadpool(
				db_update_peer,
				conn,
				peer_id,
				node_id=restore_node_id,
				is_enabled=restore_is_enabled,
				allow_all_nodes=restore_roaming,
				client_isolation=restore_isolation,
			)
		except Exception:
			_log.exception("PEER_UPDATE_DB_ROLLBACK_FAILED peer=%s", public_key[:8])

	# Runtime enable/disable and local/remote migration support. A failed runtime
	# mutation must not leave the DB reporting a state the interface never reached,
	# so these branches roll the DB row back and fail with 503.
	if old_is_remote and not new_is_remote:
		# Peer migrated FROM remote TO local — add to local WireGuard
		if peer_enabled and peer_address:
			try:
				await _wg_add_peer_runtime(
					interface_name,
					public_key,
					peer_address,
					safe_row_get(updated, "preshared_key"),
					cfg.secret_key,
				)
			except HTTPException:
				await _restore_runtime_fields()
				raise
	elif not old_is_remote and new_is_remote:
		# Peer migrated FROM local TO remote — remove from local WireGuard
		removed, stderr = await _remove_peer_from_runtime(interface_name, public_key)
		if not removed:
			_log.warning("WG_PEER_REMOVE_FAILED (migration to remote) peer=%s: %s", public_key[:8], stderr)
			await _restore_runtime_fields()
			raise HTTPException(
				status_code=503,
				detail="Failed to update peer in WireGuard runtime",
			)
	elif not new_is_remote:
		# Peer remains local — handle enable/disable toggle
		if "is_enabled" in fields_set:
			if not payload.is_enabled:
				removed, stderr = await _remove_peer_from_runtime(interface_name, public_key)
				if not removed:
					_log.warning("WG_PEER_REMOVE_FAILED (disabled) peer=%s: %s", public_key[:8], stderr)
					await _restore_runtime_fields()
					raise HTTPException(
						status_code=503,
						detail="Failed to update peer in WireGuard runtime",
					)
			elif peer_address:
				try:
					await _wg_add_peer_runtime(
						interface_name,
						public_key,
						peer_address,
						safe_row_get(updated, "preshared_key"),
						cfg.secret_key,
					)
				except HTTPException:
					await _restore_runtime_fields()
					raise
		elif "allowed_ips" in fields_set and payload.allowed_ips is not None:
			# Keep server-side cryptokey routing strict: always peer_address on server.
			# payload.allowed_ips is client-side policy and must not be pushed to server.
			if not peer_address:
				_log.warning(
					"Peer %s has no peer_address; skipped runtime allowed-ips repair",
					public_key[:8],
				)
			else:
				code, _, stderr = await run_wg_command(
					WG_BIN,
					"set",
					interface_name,
					"peer",
					public_key,
					"allowed-ips",
					peer_address,
				)
				if code != 0:
					_log.warning("Failed to update peer allowed-ips in WireGuard: %s", stderr)

	# Raised only after the nodes were notified: a revocation must still reach them.
	sync_error: HTTPException | None = None
	local_sync_needed = (old_is_remote != new_is_remote) or (
		not new_is_remote
		and any(
			k in fields_set
			for k in (
				"allowed_ips",
				"allowed_ips_mode",
				"is_enabled",
				"client_isolation",
			)
		)
	)
	if local_sync_needed:
		sync_error = await _sync_config(interface_name, conn, cfg.secret_key)
		isolation = await _apply_isolation(interface_name, conn)
		if isolation.failed:
			# The atomic swap keeps the previous rules on failure, but they lack
			# this peer. Fail closed: take the interface down for an isolated peer.
			detail = "Client isolation could not be applied"
			if not new_is_remote and peer_enabled and bool(updated["client_isolation"]):
				if await shutdown_interface_fail_closed(interface_name):
					detail += "; interface was brought down"
				else:
					detail += " and the interface could not be brought down"
			sync_error = HTTPException(status_code=503, detail=detail)

	if "node_id" in fields_set or ("is_enabled" in fields_set and (old_is_remote or new_is_remote)):
		nodes_to_notify = {old_node_id, new_node_id} - {None}
		_log.info(
			"PEER_NODE_CHANGE peer_id=%d old_node=%s new_node=%s notifying=%s",
			peer_id,
			old_node_id,
			new_node_id,
			list(nodes_to_notify),
		)
		for nid in nodes_to_notify:
			try:
				await _sync_master_path_then_notify_node(conn, nid)
			except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
				_log.warning("Failed to bump/notify config for node %s: %s", nid, exc)

	# Handle allow_all_nodes changes — notify ALL nodes when roaming status changes
	new_allow_all_nodes = bool(safe_row_get(updated, "allow_all_nodes", False))
	if "allow_all_nodes" in fields_set and old_allow_all_nodes != new_allow_all_nodes:
		_log.info(
			"PEER_ROAMING_CHANGE peer_id=%d allow_all_nodes=%s->%s notifying all nodes",
			peer_id,
			old_allow_all_nodes,
			new_allow_all_nodes,
		)
		await _notify_all_nodes(conn)
	elif new_allow_all_nodes and "is_enabled" in fields_set:
		# Roaming peer enabled/disabled — all nodes need update
		_log.info(
			"PEER_ROAMING_TOGGLE peer_id=%d is_enabled=%s notifying all nodes",
			peer_id,
			peer_enabled,
		)
		await _notify_all_nodes(conn)

	# Regenerate Unbound peer tags if blocklist settings changed
	if "blocklist_ids" in fields_set or "use_adblocker" in fields_set:
		await _safe_regenerate_peer_tags(conn)

	_log.info("PEER_UPDATED id=%d public_key=%s...", peer_id, public_key[:8])
	invalidate_peers_enriched_cache()
	if sync_error:
		raise sync_error
	updated_data = _row_to_public(updated, enabled_blocklist_ids)
	return OkResponse[PeerPublic](data=updated_data)


@router.delete(
	"/peers/{peer_id}",
	status_code=204,
	dependencies=[Depends(rate_limit(RATE_LIMIT_HEAVY))],
)
async def delete_peer(
	request: Request,
	peer_id: Annotated[int, FastAPIPath(gt=0)],
	conn: sqlite3.Connection = Depends(get_conn),
	tsdb_dir: Path = Depends(get_tsdb_dir),
	_: sqlite3.Row = Depends(require_admin),
):
	"""Delete a peer."""
	cfg = get_config(request)
	peer = await run_in_threadpool(get_peer_by_id, conn, peer_id)
	if not peer:
		raise HTTPException(status_code=404, detail="Peer not found")

	# Protect node tunnel peers from deletion.
	await _assert_not_tunnel_peer(conn, peer_id, action="delete")

	public_key = peer["public_key"]
	interface_name = peer["interface"]
	is_remote = bool(safe_row_get(peer, "node_id"))
	peer_enabled = bool(safe_row_get(peer, "is_enabled", True))
	peer_address = str(safe_row_get(peer, "peer_address", "") or "")
	old_allow_all_nodes = bool(safe_row_get(peer, "allow_all_nodes", False))

	if is_remote:
		# Remote peer: no local WG entry to remove — just delete from DB
		# and notify the node via SSE so it picks up the removal immediately
		old_node_id = peer["node_id"]
		try:
			await run_in_threadpool(db_delete_peer, conn, peer_id)
		except ValueError as e:
			raise HTTPException(status_code=409, detail=str(e))

		try:
			await _sync_master_path_then_notify_node(conn, old_node_id)
		except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
			_log.warning(
				"Failed to bump/notify config for node %s after peer delete: %s",
				old_node_id,
				exc,
			)

		# Regenerate Unbound peer tags (remote peer removed from DNS filtering)
		await _safe_regenerate_peer_tags(conn)

		_log.info(
			"PEER_DELETED (remote) id=%d public_key=%s... node=%s",
			peer_id,
			public_key[:8],
			old_node_id,
		)
		invalidate_peers_enriched_cache()
		return

	# Local peer: remove from WireGuard (fail hard - don't create ghost peers)
	removed, stderr = await _remove_peer_from_runtime(interface_name, public_key)
	if not removed:
		raise HTTPException(
			status_code=500,
			detail=f"Failed to remove peer from WireGuard: {stderr}. DB unchanged.",
		)

	# NOTE: WG runtime and SQLite are separate systems and cannot be fully atomic.
	# If DB deletion fails after runtime removal, attempt best-effort WG rollback.
	async def _restore_runtime_peer() -> None:
		if not (peer_enabled and peer_address):
			return
		try:
			await _wg_add_peer_runtime(
				interface_name,
				public_key,
				peer_address,
				safe_row_get(peer, "preshared_key"),
				cfg.secret_key,
			)
		except Exception:
			_log.exception("PEER_DELETE_WG_ROLLBACK_FAILED peer=%s", public_key[:8])

	try:
		await run_in_threadpool(db_delete_peer, conn, peer_id)
	except ValueError as e:
		await _restore_runtime_peer()
		raise HTTPException(status_code=409, detail=str(e))
	except Exception:
		_log.exception("PEER_DELETE_DB_FAILED after runtime removal peer=%s", public_key[:8])
		await _restore_runtime_peer()
		raise HTTPException(
			status_code=500,
			detail="Failed to delete peer from database after runtime removal",
		)

	if old_allow_all_nodes:
		# Roaming peer: revoke it on every node first, so a later cleanup failure cannot skip it.
		await _notify_all_nodes(conn)

	# Remove peer-scoped custom DNS rules to prevent stale "dead" entries.
	try:
		await _cleanup_peer_custom_dns_rules(conn, peer["peer_address"])
	except sqlite3.Error, OSError, ValueError, RuntimeError:
		_log.exception("Failed to cleanup peer-scoped custom DNS rules")

	config_error = await _sync_config(interface_name, conn, cfg.secret_key)
	isolation = await _apply_isolation(interface_name, conn)

	# Delete TSDB data (peer already removed, safe to force deletion)
	await run_in_threadpool(tsdb.delete_series_prefix, tsdb_dir, tsdb.Store.METRICS, tsdb.peer_series_prefix(public_key))

	await _safe_regenerate_peer_tags(conn)

	_log.info("PEER_DELETED id=%d public_key=%s...", peer_id, public_key[:8])
	invalidate_peers_enriched_cache()

	# The peer is already removed; cleanup above completed. If re-applying
	# isolation for the remaining peers failed, surface it rather than claiming a
	# clean 204 — the firewall may no longer match the DB policy.
	if isolation.failed:
		raise HTTPException(
			status_code=503,
			detail="Client isolation could not be re-applied after peer deletion",
		)
	if config_error:
		raise config_error
