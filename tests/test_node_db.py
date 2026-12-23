#!/usr/bin/env python3
#
# tests/test_node_db.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Unit tests for node/auth DB-helper boundaries.

Locks the security/reliability behaviors hardened after review: heartbeat must
not enliven pending nodes, command payloads must be finite JSON, the command
claim limit is clamped and returns the fresh delivered_at, and the stale-node /
token-refresh helpers reject non-positive durations.
"""

from __future__ import annotations

import asyncio
import importlib
import re
import sqlite3
import sys
from pathlib import Path

import pytest

from app.db import sqlite_runtime as rt
from app.db.sqlite_auth import refresh_auth_token
from app.db.sqlite_nodes import (
	_MAX_COMMAND_CLAIM_LIMIT,
	STATUS_ERROR,
	STATUS_OFFLINE,
	STATUS_ONLINE,
	STATUS_PENDING,
	VALID_NODE_COMMANDS,
	_serialize_command_payload,
	ack_node_command,
	claim_pending_node_commands,
	create_node,
	enqueue_node_command,
	enroll_node,
	mark_stale_nodes_offline,
	set_node_tunnel_peer,
	update_node_api_secret,
	update_node_heartbeat,
)
from app.db.sqlite_schema import init_schema
from app.utils.time import utcnow

_A_COMMAND = next(iter(VALID_NODE_COMMANDS))


def _status(conn: sqlite3.Connection, node_id: str) -> str:
	return conn.execute("SELECT status FROM nodes WHERE id = ?", (node_id,)).fetchone()["status"]


# ─── _serialize_command_payload (Finding 3) ──────────────────────────────────


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_serialize_command_payload_rejects_non_finite(bad):
	with pytest.raises(ValueError):
		_serialize_command_payload({"value": bad})


def test_serialize_command_payload_accepts_finite_and_sorts_keys():
	assert _serialize_command_payload({"b": 1, "a": 2}) == '{"a":2,"b":1}'
	assert _serialize_command_payload(None) == "{}"


# ─── update_node_heartbeat status transitions (Finding 2) ─────────────────────


def test_heartbeat_does_not_enliven_pending(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	assert _status(conn, "n1") == STATUS_PENDING

	assert update_node_heartbeat(conn, "n1") is True
	# Enrollment, not heartbeat, owns the pending -> online transition.
	assert _status(conn, "n1") == STATUS_PENDING


def test_heartbeat_re_enlivens_offline(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enroll_node(conn, "n1", "f" * 64)
	conn.execute("UPDATE nodes SET status = ? WHERE id = ?", (STATUS_OFFLINE, "n1"))

	update_node_heartbeat(conn, "n1")
	assert _status(conn, "n1") == STATUS_ONLINE


def test_heartbeat_leaves_error_untouched(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	conn.execute("UPDATE nodes SET status = ? WHERE id = ?", (STATUS_ERROR, "n1"))

	update_node_heartbeat(conn, "n1")
	assert _status(conn, "n1") == STATUS_ERROR


def test_enroll_then_heartbeat_keeps_online(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	assert enroll_node(conn, "n1", "a" * 64) is True
	assert _status(conn, "n1") == STATUS_ONLINE

	update_node_heartbeat(conn, "n1")
	assert _status(conn, "n1") == STATUS_ONLINE


# ─── claim_pending_node_commands (Findings 4 & 10) ────────────────────────────


def test_claim_clamps_limit_and_returns_fresh_delivered_at(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	for _ in range(_MAX_COMMAND_CLAIM_LIMIT + 25):
		enqueue_node_command(conn, "n1", _A_COMMAND)

	claimed = claim_pending_node_commands(conn, "n1", limit=10_000)

	assert len(claimed) == _MAX_COMMAND_CLAIM_LIMIT
	# Returned delivered_at must reflect the in-transaction update, not the
	# stale pre-update NULL.
	assert all(cmd["delivered_at"] is not None for cmd in claimed)


@pytest.mark.parametrize("bad_limit", [0, -1, -100])
def test_claim_non_positive_limit_returns_empty(conn, bad_limit):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enqueue_node_command(conn, "n1", _A_COMMAND)
	assert claim_pending_node_commands(conn, "n1", limit=bad_limit) == []


def test_claim_is_exclusive_across_concurrent_connections(tmp_path):
	"""Two workers racing to claim must never be handed the same command.

	`:memory:` databases are private per connection, so this needs a real file
	on disk to exercise the BEGIN IMMEDIATE exclusion `claim_pending_node_commands`
	relies on for its claim guarantee.
	"""
	db_path = tmp_path / "nodes.db"

	def _open() -> sqlite3.Connection:
		rt._ensure_sqlite_adapters()
		connection = sqlite3.connect(str(db_path), detect_types=sqlite3.PARSE_DECLTYPES)
		connection.row_factory = sqlite3.Row
		connection.execute("PRAGMA journal_mode=WAL")
		return connection

	conn_a = _open()
	init_schema(conn_a)
	create_node(conn_a, "n1", "N1", "example.com", 51820, "hash")
	for _ in range(10):
		enqueue_node_command(conn_a, "n1", _A_COMMAND)

	conn_b = _open()
	try:
		claimed_a = claim_pending_node_commands(conn_a, "n1", limit=10)
		# conn_a's BEGIN IMMEDIATE transaction has already committed by the time
		# claim_pending_node_commands() returns, so this must not block forever.
		claimed_b = claim_pending_node_commands(conn_b, "n1", limit=10)

		ids_a = {cmd["id"] for cmd in claimed_a}
		ids_b = {cmd["id"] for cmd in claimed_b}
		assert ids_a, "first claim should have found the freshly enqueued commands"
		assert ids_a.isdisjoint(ids_b), "the same command must not be claimed twice"
	finally:
		conn_a.close()
		conn_b.close()


# ─── input validation (Findings 6 & 9) ───────────────────────────────────────


@pytest.mark.parametrize("bad", [0, -1, -90])
def test_mark_stale_nodes_offline_rejects_non_positive(conn, bad):
	with pytest.raises(ValueError):
		mark_stale_nodes_offline(conn, stale_seconds=bad)


@pytest.mark.parametrize("bad", [0, -1])
def test_refresh_auth_token_rejects_non_positive_hours(conn, bad):
	with pytest.raises(ValueError):
		refresh_auth_token(conn, "some-token", hours=bad)


# ─── update_node_api_secret re-enrollment boundary (P2.2) ─────────────────────


def _make_tunnel_peer(conn: sqlite3.Connection, node_id: str) -> int:
	"""Create an enabled peer and bind it as the node's tunnel peer."""
	now = utcnow()
	cur = conn.execute(
		"""
		INSERT INTO peers (public_key, allowed_ips, is_enabled, created_at, updated_at)
		VALUES (?, ?, 1, ?, ?)
		""",
		(f"pk-{node_id}", "10.0.0.2/32", now, now),
	)
	peer_id = cur.lastrowid
	assert set_node_tunnel_peer(conn, node_id, peer_id) is True
	return peer_id


def _peer_enabled(conn: sqlite3.Connection, peer_id: int) -> int:
	return conn.execute("SELECT is_enabled FROM peers WHERE id = ?", (peer_id,)).fetchone()["is_enabled"]


def test_token_regen_disables_tunnel_peer(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enroll_node(conn, "n1", "f" * 64)
	peer_id = _make_tunnel_peer(conn, "n1")
	assert _peer_enabled(conn, peer_id) == 1

	assert update_node_api_secret(conn, "n1", "new-hash") is True

	# Boundary: old WireGuard key is disabled in the DB; node is pending again.
	assert _peer_enabled(conn, peer_id) == 0
	assert _status(conn, "n1") == STATUS_PENDING


def test_token_regen_purges_unacked_commands_but_keeps_acked(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	# One command that will be delivered + acked, one left unacked.
	enqueue_node_command(conn, "n1", _A_COMMAND)
	enqueue_node_command(conn, "n1", _A_COMMAND)
	claimed = claim_pending_node_commands(conn, "n1", limit=1)
	assert len(claimed) == 1
	assert ack_node_command(conn, "n1", claimed[0]["id"]) is True

	update_node_api_secret(conn, "n1", "new-hash")

	rows = conn.execute("SELECT id, acked_at FROM node_commands WHERE node_id = ?", ("n1",)).fetchall()
	# Unacked command is purged; the acked one survives (audit trail).
	assert len(rows) == 1
	assert rows[0]["acked_at"] is not None


def test_enroll_re_enables_tunnel_peer_after_regen(conn):
	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enroll_node(conn, "n1", "f" * 64)
	peer_id = _make_tunnel_peer(conn, "n1")

	update_node_api_secret(conn, "n1", "new-hash")
	assert _peer_enabled(conn, peer_id) == 0

	# Successful re-enrollment re-enables the reused tunnel peer.
	assert enroll_node(conn, "n1", "a" * 64) is True
	assert _peer_enabled(conn, peer_id) == 1


# ─── SSE session validity across token regeneration ───────────────────────────


def test_node_session_is_current_ends_after_token_regeneration(conn):
	from app.api.nodes_sync import node_session_is_current

	create_node(conn, "n1", "N1", "example.com", 51820, "hash-old")
	enroll_node(conn, "n1", "a" * 64)
	assert node_session_is_current(conn, "n1", "hash-old") is True

	# Regeneration swaps the secret and resets the node to pending: the SSE
	# stream that authenticated with the old secret must be told to close.
	assert update_node_api_secret(conn, "n1", "hash-new") is True
	assert node_session_is_current(conn, "n1", "hash-old") is False
	assert node_session_is_current(conn, "n1", "hash-new") is False  # still pending
	enroll_node(conn, "n1", "b" * 64)
	assert node_session_is_current(conn, "n1", "hash-new") is True
	assert node_session_is_current(conn, "n1", "hash-old") is False


def test_node_session_is_current_false_for_deleted_node(conn):
	from app.api.nodes_sync import node_session_is_current

	assert node_session_is_current(conn, "missing", "x") is False


# ─── schema upgrade / token refresh contracts (DB-layer review) ───────────────


def test_init_schema_upgrades_peers_table_without_node_id():
	"""A pre-node database must reach the migration instead of failing on the node_id index."""
	rt._ensure_sqlite_adapters()
	old = sqlite3.connect(":memory:", detect_types=sqlite3.PARSE_DECLTYPES)
	old.row_factory = sqlite3.Row
	try:
		old.execute(
			"""
			CREATE TABLE peers (
				id INTEGER PRIMARY KEY AUTOINCREMENT, public_key TEXT NOT NULL UNIQUE, allowed_ips TEXT NOT NULL,
				interface TEXT NOT NULL DEFAULT 'wg0', peer_address TEXT, created_at timestamp NOT NULL, updated_at timestamp NOT NULL
			)
			"""
		)
		old.execute("INSERT INTO peers (public_key, allowed_ips, created_at, updated_at) VALUES ('pk-old', '10.0.0.2/32', ?, ?)", (utcnow(), utcnow()))
		old.commit()
		init_schema(old)
		assert "node_id" in {r["name"] for r in old.execute("PRAGMA table_info(peers)")}
		assert old.execute("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_peers_node_id'").fetchone() is not None
		assert old.execute("SELECT public_key FROM peers").fetchall()[0]["public_key"] == "pk-old"
	finally:
		old.close()


def test_refresh_auth_token_never_shortens_a_session(conn):
	from datetime import timedelta

	from app.db.sqlite_auth import create_auth_token, get_user_by_token
	from app.db.sqlite_users import create_user

	user_id = create_user(conn, "refresh-user", "hash")
	now = utcnow()
	create_auth_token(conn, user_id, "long", now + timedelta(hours=4), now + timedelta(hours=24))
	create_auth_token(conn, user_id, "short", now + timedelta(minutes=10), now + timedelta(minutes=30))

	def _expiry(token: str):
		from app.utils.crypto import hash_token

		return conn.execute("SELECT expires_at FROM auth_tokens WHERE token_hash = ?", (hash_token(token),)).fetchone()["expires_at"]

	before = _expiry("long")
	assert refresh_auth_token(conn, "long", hours=1) is True
	assert _expiry("long") == before  # 4 h left stays 4 h, not ~1 h
	assert get_user_by_token(conn, "long") is not None

	assert refresh_auth_token(conn, "short", hours=1) is True
	assert _expiry("short") <= now + timedelta(minutes=30, seconds=1)  # still capped by max_expires_at
	assert _expiry("short") > now + timedelta(minutes=10)


def test_redact_keys_shortens_keys_embedded_in_messages():
	_redact_keys = _import_wg_manager()._redact_keys

	key = "A" * 43 + "="
	out = _redact_keys(f"wg set wg0 peer {key} allowed-ips 10.0.0.2/32 failed")
	assert key not in out and "AAAAAAAA..." in out and out.endswith("failed")


def test_init_queue_closes_connection_when_initialisation_fails(tmp_path, monkeypatch):
	from app.node import metrics_queue

	opened: list[sqlite3.Connection] = []
	real_connect = sqlite3.connect

	def tracking_connect(*args, **kwargs):
		conn = real_connect(*args, **kwargs)
		opened.append(conn)
		return conn

	monkeypatch.setattr(metrics_queue.sqlite3, "connect", tracking_connect)
	monkeypatch.setattr(metrics_queue, "_init_schema", lambda _c: (_ for _ in ()).throw(sqlite3.OperationalError("boom")))
	with pytest.raises(sqlite3.OperationalError):
		metrics_queue.init_queue(tmp_path)
	with pytest.raises(sqlite3.ProgrammingError):
		opened[0].execute("SELECT 1")  # closed


def test_connect_refuses_group_writable_data_dir_when_chmod_fails(tmp_path, monkeypatch):
	data = tmp_path / "data"
	data.mkdir()
	data.chmod(0o770)
	real_chmod = type(data).chmod

	def chmod_denied(self, mode, *args, **kwargs):
		if self == data:
			raise PermissionError("denied")
		return real_chmod(self, mode, *args, **kwargs)

	monkeypatch.setattr(type(data), "chmod", chmod_denied)
	with pytest.raises(RuntimeError, match="group/other writable"):
		rt.connect(data / "wirebuddy.db")


def test_connect_tolerates_unchangeable_but_not_writable_data_dir(tmp_path, monkeypatch):
	data = tmp_path / "data"
	data.mkdir()
	data.chmod(0o750)
	real_chmod = type(data).chmod

	def chmod_denied(self, mode, *args, **kwargs):
		if self == data:
			raise PermissionError("denied")
		return real_chmod(self, mode, *args, **kwargs)

	monkeypatch.setattr(type(data), "chmod", chmod_denied)
	conn = rt.connect(data / "wirebuddy.db")
	rt.close_connection(conn)


def test_connect_tightens_group_writable_data_dir(tmp_path):
	data = tmp_path / "data"
	data.mkdir()
	data.chmod(0o777)
	rt.close_connection(rt.connect(data / "wirebuddy.db"))
	assert (data.stat().st_mode & 0o777) == 0o700


# --- wg_manager: all-or-nothing interface apply (fake wg/wg-quick/ip, no root needed) ---


class _FakeWireGuardHost:
	"""In-memory stand-in for wg, wg-quick and ip, tracking files, peers and routes."""

	def __init__(self, wg, conf_dir, *, fail_up: dict[str, int], show_interfaces_fails: bool = False, fail_peer_set: frozenset[str] = frozenset()):
		self.wg = wg
		self.conf_dir = conf_dir
		self.fail_up = fail_up
		self.fail_peer_set = fail_peer_set
		self.show_interfaces_fails = show_interfaces_fails
		self.running: set[str] = set()
		self.runtime_conf: dict[str, str] = {}
		self.peers: dict[str, dict[str, tuple[str, str, str]]] = {}
		self.routes: set[tuple[str, str]] = set()
		self.quick_calls: list[tuple[str, str]] = []
		self.down_conf: list[tuple[str, str]] = []

	def start(self, name: str, peers: dict[str, str]) -> None:
		self.running.add(name)
		self.runtime_conf[name] = (self.conf_dir / f"{name}.conf").read_text()
		self.peers[name] = {key: (ip, "(none)", "0") for key, ip in peers.items()}
		self.routes |= {(name, ip) for ip in peers.values()}

	def files(self) -> dict[str, str]:
		return {p.name: p.read_text() for p in sorted(self.conf_dir.glob("*.conf"))}

	def state(self):
		return self.files(), {k: dict(v) for k, v in self.peers.items()}, set(self.routes), set(self.running)

	def run(self, cmd, timeout=30):
		binary, args = cmd[0], cmd[1:]
		if binary == self.wg._WG_QUICK_BIN:
			return self._quick(args[0], args[1])
		if binary == self.wg._WG_BIN:
			return self._wg(args)
		if binary == self.wg._IP_BIN:
			return self._ip(args)
		raise AssertionError(f"unexpected command {cmd}")

	def _quick(self, verb, name):
		if verb == "down":
			# wg-quick takes the hooks from the file it is pointed at (a snapshot path or the live <name>.conf).
			source = Path(name) if "/" in name else self.conf_dir / f"{name}.conf"
			name = source.stem
			self.down_conf.append((name, source.read_text()))
		self.quick_calls.append((verb, name))
		if verb == "up":
			if self.fail_up.get(name, 0) > 0:
				self.fail_up[name] -= 1
				return 1, "", "wg-quick: simulated failure"
			self.running.add(name)
			self.runtime_conf[name] = (self.conf_dir / f"{name}.conf").read_text()
			return 0, "", ""
		self.running.discard(name)
		self.runtime_conf.pop(name, None)
		self.peers.pop(name, None)
		self.routes = {r for r in self.routes if r[0] != name}
		return 0, "", ""

	def _wg(self, args):
		if args[:2] == ["show", "interfaces"]:
			if self.show_interfaces_fails:
				return 1, "", "simulated wg failure"
			return 0, " ".join(sorted(self.running)), ""
		if args[0] == "show" and args[2] == "dump":
			rows = ["priv\tpub\t51820\toff"]
			for key, (ip, endpoint, keepalive) in self.peers.get(args[1], {}).items():
				rows.append("\t".join([key, "(none)", endpoint, ip, "0", "0", "0", keepalive]))
			return 0, "\n".join(rows), ""
		if args[0] == "set":
			iface, key = args[1], args[3]
			if args[4] == "remove":
				self.peers.get(iface, {}).pop(key, None)
			elif key in self.fail_peer_set:
				return 1, "", "simulated wg set failure"
			else:
				ip = args[5]
				endpoint = args[args.index("endpoint") + 1] if "endpoint" in args else "(none)"
				keepalive = args[args.index("persistent-keepalive") + 1]
				self.peers.setdefault(iface, {})[key] = (ip, endpoint, keepalive)
			return 0, "", ""
		raise AssertionError(f"unexpected wg command {args}")

	def _ip(self, args):
		verb, target, iface = args[2], args[3], args[5]
		if verb == "replace":
			self.routes.add((iface, target))
		elif verb == "delete":
			self.routes.discard((iface, target))
		return 0, "", ""


def _wg_key(n: int) -> str:
	import base64

	return base64.b64encode(bytes([n]) * 32).decode()


def _wg_iface(wg, name: str, n: int, port: int):
	return wg.InterfaceConfig(name, _wg_key(n), f"10.{n}.0.1/24", None, port)


def _wg_iface_payload(name: str, n: int, port: int) -> dict:
	return {"name": name, "private_key": _wg_key(n), "address": f"10.{n}.0.1/24", "listen_port": port}


def _import_wg_manager():
	"""Import wg_manager on hosts without wireguard-tools (CI runner); it resolves its binaries at import time."""
	if "app.node.wg_manager" not in sys.modules:
		with pytest.MonkeyPatch.context() as patch:
			# One distinct fake path per tool: the fake host dispatches on it.
			patch.setattr("app.utils.binaries.first_executable", lambda candidates: f"/fake-bin/{Path(next(iter(candidates))).name}")
			importlib.import_module("app.node.wg_manager")
	return sys.modules["app.node.wg_manager"]


@pytest.fixture
def wg_host(tmp_path, monkeypatch):
	wg = _import_wg_manager()

	conf_dir = tmp_path / "wireguard"
	monkeypatch.setattr(wg, "WG_CONFIG_DIR", conf_dir)
	monkeypatch.setattr(wg, "_get_default_route_iface", lambda: "eth0")

	def make(**kwargs):
		host = _FakeWireGuardHost(wg, conf_dir, **kwargs)
		monkeypatch.setattr(wg, "_run", host.run)
		return host

	return wg, conf_dir, make


@pytest.mark.parametrize("scenario", ["reload-fails-mid-way", "second-new-interface-fails"])
def test_apply_config_failure_restores_files_peers_and_routes_of_three_interfaces(wg_host, scenario):
	wg, _conf_dir, make = wg_host
	peers = {"wg0": {_wg_key(100): "10.1.0.2/32"}, "wg1": {_wg_key(101): "10.2.0.2/32"}, "wg2": {_wg_key(102): "10.3.0.2/32"}}
	old = {"wg0": (1, 51820), "wg1": (2, 51821), "wg2": (3, 51822)}
	if scenario == "reload-fails-mid-way":
		# wg0 unchanged, wg1 reload fails after wg-quick down, wg2 changed but never reached.
		host = make(fail_up={"wg1": 1})  # only the reload fails, the rollback up works
		new = {"wg0": (1, 51820), "wg1": (2, 51999), "wg2": (3, 51998)}
		seeded = ["wg0", "wg1", "wg2"]
	else:
		# wg0 running and unchanged, wg1 and wg2 are new; starting wg2 fails after wg1 came up.
		host = make(fail_up={"wg2": 99})
		new = old
		seeded = ["wg0"]
	for name in seeded:
		wg._write_interface_config(name, _wg_iface(wg, name, *old[name][:1], old[name][1]), "eth0")
		host.start(name, peers[name])
	payload = {
		"config_version": "v2",
		"interfaces": [_wg_iface_payload(n, new[n][0], new[n][1]) for n in ("wg0", "wg1", "wg2")],
		"peers": [{"interface": n, "public_key": next(iter(peers[n])), "peer_address": next(iter(peers[n].values()))} for n in peers],
	}
	before = host.state()

	with pytest.raises(RuntimeError, match="wg-quick"):
		wg._apply_config_locked(payload)

	assert host.state() == before
	assert ("down", "wg0") not in host.quick_calls and ("up", "wg0") not in host.quick_calls
	for name in host.running:
		assert host.runtime_conf[name] == host.files()[f"{name}.conf"]


def test_apply_config_peer_sync_failure_after_reload_restores_interface_and_peers(wg_host):
	"""A failing `wg set` in the peer phase rolls back the already reloaded interface, not only its peers."""
	wg, _conf_dir, make = wg_host
	old_peer, new_peer = _wg_key(100), _wg_key(101)
	host = make(fail_up={}, fail_peer_set=frozenset({new_peer}))
	wg._write_interface_config("wg0", _wg_iface(wg, "wg0", 1, 51820), "eth0")
	host.start("wg0", {old_peer: "10.1.0.2/32"})
	before = host.state()
	payload = {
		"config_version": "v2",
		"interfaces": [_wg_iface_payload("wg0", 1, 51999)],
		"peers": [{"interface": "wg0", "public_key": new_peer, "peer_address": "10.1.0.3/32"}],
	}

	with pytest.raises(RuntimeError, match="wg set failure"):
		wg._apply_config_locked(payload)

	assert ("up", "wg0") in host.quick_calls, "the reload must have succeeded before the peer phase failed"
	assert host.state() == before
	assert host.runtime_conf["wg0"] == host.files()["wg0.conf"]


def _phy_of(conf: str) -> str:
	return re.search(r"POSTROUTING -o (\S+) -j MASQUERADE", next(line for line in conf.splitlines() if line.startswith("PostDown")))[1]


def test_node_reload_tears_down_with_the_hooks_that_were_applied(wg_host, monkeypatch):
	"""A changed default-route interface rewrites the hooks before the reload; down must still run the old PostDown."""
	wg, conf_dir, make = wg_host
	host = make(fail_up={})
	payload = {"config_version": "v1", "interfaces": [_wg_iface_payload("wg0", 1, 51820)], "peers": []}
	wg._apply_config_locked(payload)
	assert (conf_dir / ".applied" / "wg0.conf").is_file()

	monkeypatch.setattr(wg, "_get_default_route_iface", lambda: "eth1")
	wg._apply_config_locked({**payload, "config_version": "v2"})

	assert _phy_of(host.files()["wg0.conf"]) == "eth1"
	assert [(n, _phy_of(c)) for n, c in host.down_conf] == [("wg0", "eth0")]
	assert _phy_of((conf_dir / ".applied" / "wg0.conf").read_text()) == "eth1"


@pytest.mark.parametrize("separator", ["\n", "\r", "\x0c", "\u2028"])
def test_node_config_writer_refuses_a_value_containing_a_line_break(wg_host, separator):
	wg, conf_dir, _ = wg_host
	address6 = f"fd00::1%x{separator}PostUp = id"
	with pytest.raises(ValueError, match="line break"):
		wg._write_interface_config("wg0", wg.InterfaceConfig("wg0", _wg_key(1), "10.1.0.1/24", address6, 51820))
	assert not (conf_dir / "wg0.conf").exists()


def test_node_snapshot_is_dropped_by_down_and_follows_failed_up_by_real_state(wg_host):
	wg, conf_dir, make = wg_host
	host = make(fail_up={"wg0": 1})
	wg._write_interface_config("wg0", _wg_iface(wg, "wg0", 1, 51820), "eth0")
	snapshot = conf_dir / ".applied" / "wg0.conf"

	with pytest.raises(RuntimeError, match="wg-quick"):
		wg._wg_quick_up("wg0")
	assert not snapshot.exists(), "a failed up of an interface that is not running leaves no snapshot"

	wg._wg_quick_up("wg0")
	assert snapshot.is_file()
	assert wg._wg_quick_down("wg0")[0] == 0
	assert not snapshot.exists()

	# A timed-out up that actually brought the interface up keeps a snapshot.
	real_quick = host._quick

	def up_then_fail(verb, name):
		if verb == "up":
			real_quick("up", name)
			host.fail_up["wg0"] = 0
			return -1, "", "timeout"
		return real_quick(verb, name)

	host._quick = up_then_fail
	with pytest.raises(RuntimeError, match="timeout"):
		wg._wg_quick_up("wg0")
	assert snapshot.is_file()

	# A failed up on an interface that already runs must not replace the snapshot.
	wg._write_interface_config("wg0", _wg_iface(wg, "wg0", 1, 51820), "eth0")
	snapshot.write_text("# applied\n")
	host.fail_up["wg0"] = 1
	host._quick = real_quick
	with pytest.raises(RuntimeError):
		wg._wg_quick_up("wg0")
	assert snapshot.read_text() == "# applied\n"


def test_apply_config_aborts_untouched_when_running_interfaces_cannot_be_queried(wg_host):
	wg, _conf_dir, make = wg_host
	host = make(fail_up={}, show_interfaces_fails=True)
	wg._write_interface_config("wg0", _wg_iface(wg, "wg0", 1, 51820), "eth0")
	host.start("wg0", {_wg_key(100): "10.1.0.2/32"})
	before = host.state()
	payload = {"config_version": "v2", "interfaces": [_wg_iface_payload("wg0", 1, 51999)], "peers": []}

	with pytest.raises(RuntimeError, match="query running WireGuard interfaces"):
		wg._apply_config_locked(payload)

	assert host.state() == before
	assert host.quick_calls == []


@pytest.mark.parametrize(
	("peers", "master"),
	[
		([("wg0", 100, "10.1.0.2/32"), ("wg0", 101, "10.1.0.2/32")], None),
		([("wg0", 100, "10.1.0.2/32"), ("wg1", 101, "10.1.0.2")], None),
		([("wg0", 100, "10.1.0.2/32")], ("wg1", 102, "10.1.0.2/32")),
		([("wg0", 100, "fd00::2/128, 10.1.0.3/32"), ("wg1", 101, "fd00::2/128")], None),
	],
)
def test_apply_config_rejects_duplicate_peer_host_routes_before_any_change(wg_host, peers, master):
	wg, conf_dir, make = wg_host
	host = make(fail_up={})
	payload = {
		"config_version": "v1",
		"interfaces": [_wg_iface_payload("wg0", 1, 51820), _wg_iface_payload("wg1", 2, 51821)],
		"peers": [{"interface": i, "public_key": _wg_key(n), "peer_address": addr} for i, n, addr in peers],
	}
	if master:
		payload["master_peer"] = {"interface": master[0], "public_key": _wg_key(master[1]), "peer_address": master[2]}
	with pytest.raises(ValueError, match="Duplicate peer host route"):
		wg._apply_config_locked(payload)
	assert host.quick_calls == []
	assert not conf_dir.exists() or not list(conf_dir.iterdir())


def test_apply_config_manages_no_dns_firewall_rules(wg_host, monkeypatch):
	"""Remote-peer DNS reaches the master through the tunnel (forwarded), so a node opens no port 53 and runs no resolver."""
	wg, _conf_dir, make = wg_host
	host = make(fail_up={})
	commands: list[list[str]] = []
	run = host.run

	def recording_run(cmd, timeout=30):
		commands.append(list(cmd))
		return run(cmd, timeout=timeout)

	monkeypatch.setattr(wg, "_run", recording_run)
	key = _wg_key(100)
	payload = {
		"config_version": "v1",
		"interfaces": [_wg_iface_payload("wg0", 1, 51820)],
		"peers": [{"interface": "wg0", "public_key": key, "peer_address": "10.1.0.2/32"}],
	}
	wg._apply_config_locked(payload)
	assert commands, "expected the node to apply the config through wg tooling"
	assert all(Path(cmd[0]).name in {"wg", "wg-quick", "ip"} for cmd in commands)
	assert not any("53" in cmd or "iptables" in Path(cmd[0]).name for cmd in commands)


def test_node_speedtest_passes_no_geoip_country_resolver(monkeypatch):
	"""A node loads no GeoIP data, so the speedtest must not ask for a DNS-based country lookup."""
	import asyncio
	from types import SimpleNamespace

	import gillbates_speedtest

	_import_wg_manager()
	from app.node import daemon

	seen: dict = {}

	class _Lease:
		async def __aenter__(self):
			return self

		async def __aexit__(self, *_exc):
			return False

		def mark_success(self):
			pass

	async def acquire(*_args, **_kwargs):
		return _Lease()

	async def run(**kwargs):
		seen.update(kwargs)
		return {"status": "ok", "download_mbit": 1.0, "upload_mbit": 1.0}

	class _Client:
		async def post(self, *_args, **_kwargs):
			return SimpleNamespace(raise_for_status=lambda: None)

	monkeypatch.setattr(gillbates_speedtest, "acquire_speedtest_run_lease_async", acquire)
	monkeypatch.setattr(gillbates_speedtest, "run_speedtest", run)
	assert asyncio.run(daemon._run_node_speedtest(_Client(), "https://master.example", "secret", "")) is True
	assert "country_resolver" not in seen


def test_failed_nightly_speedtest_backs_off_before_retrying(monkeypatch):
	"""Inside the night window the scheduled wait is 0, so a failed run must not retry back-to-back."""
	import asyncio

	_import_wg_manager()
	from app.node import daemon

	shutdown = asyncio.Event()
	runs: list[int] = []
	sleeps: list[float] = []

	async def failing_run(*_args):
		runs.append(1)
		if len(runs) >= 2:
			shutdown.set()
		return False

	async def recording_sleep(seconds, _event):
		sleeps.append(seconds)
		return seconds > 0

	monkeypatch.setattr(daemon, "_read_last_speedtest_run", lambda: None)
	monkeypatch.setattr(daemon, "_seconds_until_night_window", lambda: 0.0)
	monkeypatch.setattr(daemon, "_run_node_speedtest", failing_run)
	monkeypatch.setattr(daemon, "_interruptible_sleep", recording_sleep)

	asyncio.run(daemon._speedtest_scheduler(None, "https://master.example", "secret", "", shutdown))

	assert len(runs) == 1
	assert sleeps == [0.0, daemon._SPEEDTEST_RETRY_DELAY_SECONDS]


@pytest.mark.parametrize(
	"chunks",
	[
		[b"event: a\ndata: x\n\n"],
		[b"event: a\r\ndata: x\r\n\r\n"],
		[b"event: a\rdata: x\r\r"],
		[b"event: a\r", b"\ndata: x\r", b"\n\r", b"\n"],
	],
	ids=["lf", "crlf", "cr", "crlf-split-across-chunks"],
)
def test_sse_line_reader_accepts_every_spec_line_ending(chunks):
	import asyncio

	_import_wg_manager()
	from app.node import daemon

	class _Response:
		async def aiter_bytes(self):
			for chunk in chunks:
				yield chunk

	async def collect():
		return [line async for line in daemon._aiter_bounded_lines(_Response(), 1024)]

	assert asyncio.run(collect()) == ["event: a", "data: x", ""]


def _generated_hooks(address: str, address6: str | None = None, outbound: str = "ens3") -> tuple[str, str]:
	import ipaddress

	from app.utils.wireguard_hooks import build_default_firewall_rules

	v6 = str(ipaddress.ip_interface(address6).network) if address6 else None
	return build_default_firewall_rules(str(ipaddress.ip_interface(address).network), v6, outbound)


def _legacy_interfaces_db() -> sqlite3.Connection:
	"""In-memory database whose interfaces table predates the hooks_auto column."""
	rt._ensure_sqlite_adapters()
	old = sqlite3.connect(":memory:", detect_types=sqlite3.PARSE_DECLTYPES)
	old.row_factory = sqlite3.Row
	old.execute(
		"""
		CREATE TABLE interfaces (
			id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, private_key TEXT NOT NULL,
			public_key TEXT NOT NULL, address TEXT NOT NULL, address6 TEXT, listen_port INTEGER NOT NULL DEFAULT 51820,
			client_endpoint_port INTEGER, dns TEXT, post_up TEXT, post_down TEXT,
			is_enabled INTEGER NOT NULL DEFAULT 1, show_on_dashboard INTEGER NOT NULL DEFAULT 1,
			created_at timestamp NOT NULL, updated_at timestamp NOT NULL
		)
		"""
	)
	return old


def _insert_legacy_interface(old: sqlite3.Connection, name: str, address: str, address6: str | None, post_up, post_down) -> None:
	old.execute(
		"INSERT INTO interfaces (name, private_key, public_key, address, address6, post_up, post_down, created_at, updated_at) "
		"VALUES (?, 'k', 'p', ?, ?, ?, ?, ?, ?)",
		(name, address, address6, post_up, post_down, utcnow(), utcnow()),
	)


def test_init_schema_flags_only_exact_generated_hooks_on_existing_interfaces():
	"""Existing rows get hooks_auto=1 only when both hooks equal the generated defaults for their own subnets."""
	old = _legacy_interfaces_db()
	try:
		up, down = _generated_hooks("10.13.13.1/24", "fd13::1/64")
		_insert_legacy_interface(old, "wg0", "10.13.13.1/24", "fd13::1/64", up, down)
		# Edited hook, stale subnet, one NULL hook and a custom pair must all stay user-defined.
		_insert_legacy_interface(
			old, "wg1", "10.13.14.1/24", None, _generated_hooks("10.13.14.1/24")[0] + "; ip link show %i", _generated_hooks("10.13.14.1/24")[1]
		)
		_insert_legacy_interface(old, "wg2", "10.13.15.1/24", None, *_generated_hooks("10.13.99.1/24"))
		_insert_legacy_interface(old, "wg3", "10.13.16.1/24", None, _generated_hooks("10.13.16.1/24")[0], None)
		_insert_legacy_interface(old, "wg4", "10.13.17.1/24", None, "iptables -A FORWARD -i %i -j ACCEPT", "iptables -D FORWARD -i %i -j ACCEPT")
		old.commit()
		init_schema(old)
		flags = {r["name"]: r["hooks_auto"] for r in old.execute("SELECT name, hooks_auto FROM interfaces")}
		assert flags == {"wg0": 1, "wg1": 0, "wg2": 0, "wg3": 0, "wg4": 0}
		# A second run neither re-decides nor fails.
		old.execute("UPDATE interfaces SET hooks_auto = 0 WHERE name = 'wg0'")
		old.commit()
		init_schema(old)
		assert old.execute("SELECT hooks_auto FROM interfaces WHERE name = 'wg0'").fetchone()[0] == 0
	finally:
		old.close()


def test_fresh_schema_has_hooks_auto_and_db_layer_round_trips_it(conn):
	from app.db.sqlite_interfaces import create_interface, get_interface, update_interface

	create_interface(conn, "wg0", "k", "p", "10.13.13.1/24", post_up="u", post_down="d", hooks_auto=True)
	assert get_interface(conn, "wg0")["hooks_auto"] == 1
	# Omitted hooks_auto keeps the stored value; an explicit False clears it.
	update_interface(conn, "wg0", "10.13.13.1/24", None, 51820, None, "u", "d")
	assert get_interface(conn, "wg0")["hooks_auto"] == 1
	update_interface(conn, "wg0", "10.13.13.1/24", None, 51820, None, "u2", "d", hooks_auto=False)
	assert get_interface(conn, "wg0")["hooks_auto"] == 0


# ─── Config poll, SSE liveness stamp, metrics queue gaps ──────────────────────
def test_unchanged_config_poll_is_not_applied_again(conn, monkeypatch):
	import asyncio
	import json

	_import_wg_manager()
	from app.api.nodes_sync import get_config_endpoint
	from app.db.sqlite_nodes import get_node
	from app.node import daemon

	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enroll_node(conn, "n1", "f" * 64)
	conn.execute("UPDATE nodes SET config_version = 'v1' WHERE id = 'n1'")
	conn.commit()
	applied: list[dict] = []
	monkeypatch.setattr(daemon, "apply_config", lambda cfg: applied.append(cfg) or cfg["config_version"])

	class _Response:
		def __init__(self, body: bytes):
			self.headers = {}
			self._body = body

		def raise_for_status(self):
			return None

		async def aiter_bytes(self):
			yield self._body

		async def __aenter__(self):
			return self

		async def __aexit__(self, *exc):
			return False

	class _Client:
		def stream(self, method, url, headers=None, params=None):
			node = get_node(conn, "n1")
			body = get_config_endpoint(version=(params or {}).get("version"), node=node, conn=conn)
			return _Response(json.dumps(body).encode())

	def pull(version):
		return asyncio.run(daemon._pull_config(_Client(), "https://master.example", version, "secret", "fp"))

	first = pull(None)
	assert first is not None
	assert len(applied) == 1
	assert pull(first) is None
	assert len(applied) == 1


def test_pull_config_refuses_payload_without_interfaces_or_peers(monkeypatch):
	import asyncio
	import json

	_import_wg_manager()
	from app.node import daemon

	monkeypatch.setattr(daemon, "apply_config", lambda cfg: pytest.fail("apply_config must not run"))

	class _Response:
		headers = {}

		def raise_for_status(self):
			return None

		async def aiter_bytes(self):
			yield json.dumps({"status": "ok", "data": {"config_version": "v1"}}).encode()

		async def __aenter__(self):
			return self

		async def __aexit__(self, *exc):
			return False

	class _Client:
		def stream(self, *args, **kwargs):
			return _Response()

	with pytest.raises(RuntimeError, match="interfaces and peers must be lists"):
		asyncio.run(daemon._pull_config(_Client(), "https://master.example", "v0", "secret", "fp"))


def test_sse_stamp_stays_fresh_across_keepalives(conn, monkeypatch):
	import asyncio
	from datetime import timedelta

	from app.api import nodes_sync
	from app.db import sqlite_nodes
	from app.db.sqlite_nodes import is_node_sse_connected

	create_node(conn, "n1", "N1", "example.com", 51820, "hash")
	enroll_node(conn, "n1", "f" * 64)
	clock = {"t": 0.0}
	base = utcnow()
	monkeypatch.setattr(nodes_sync.time, "monotonic", lambda: clock["t"])
	monkeypatch.setattr(sqlite_nodes, "utcnow", lambda: base + timedelta(seconds=clock["t"]))

	async def _run_db(_db_path, fn, *args):
		return fn(conn, *args)

	async def _no_commands(_db_path, _node_id):
		return []

	async def _valid(*_args):
		return True

	async def _subscribe(_node_id, shutdown_event=None):
		for tick in (25.0, 50.0, 75.0):
			clock["t"] = tick
			yield ": keepalive\n\n"
			assert is_node_sse_connected(conn, "n1"), f"flapped offline at t={tick}"

	class _Request:
		app = type("A", (), {"state": type("S", (), {"db_path": "x", "shutdown_signal_event": None})()})()

		async def is_disconnected(self):
			return False

	monkeypatch.setattr(nodes_sync, "_run_with_short_lived_conn", _run_db)
	monkeypatch.setattr(nodes_sync, "_claim_pending_command_events", _no_commands)
	monkeypatch.setattr(nodes_sync, "node_session_is_current", lambda *a: True)
	monkeypatch.setattr(nodes_sync.node_notifier, "subscribe", _subscribe)
	node = conn.execute("SELECT * FROM nodes WHERE id = 'n1'").fetchone()

	async def _drive():
		response = await nodes_sync.node_events(_Request(), node)
		async for _ in response.body_iterator:
			pass

	asyncio.run(_drive())


def test_pending_batch_stops_at_a_corrupt_row_instead_of_leaving_a_gap(tmp_path):
	from app.node import metrics_queue

	queue = metrics_queue.init_queue(tmp_path)
	try:
		for seq in range(1, 6):
			data = "not-json" if seq == 3 else '{"public_key": "k"}'
			queue.execute("INSERT INTO metrics_queue (seq, ts, metric_type, data) VALUES (?, 't', 'peer_traffic', ?)", (seq, data))
		queue.execute("UPDATE metrics_queue_meta SET pending_count = 5 WHERE id = 1")
		queue.commit()
		assert [m.seq for m in metrics_queue.get_pending_batch(queue)] == [1, 2]
		metrics_queue.ack_up_to_seq(queue, 2)
		assert [m.seq for m in metrics_queue.get_pending_batch(queue)] == [4, 5]
	finally:
		metrics_queue.close_queue(queue)


def test_event_stream_routes_keep_no_database_connection():
	"""A dependency connection lives as long as the stream and would block a backup restore."""
	from app.api import nodes, nodes_sync, speedtest
	from app.utils.deps import get_conn

	def calls(dependant):
		for child in dependant.dependencies:
			yield child.call
			yield from calls(child)

	streams = {nodes_sync.node_events, nodes.stream_node_speedtest_progress, speedtest.trigger_speedtest_stream}
	routes = [r for m in (nodes, nodes_sync, speedtest) for r in m.router.routes if getattr(r, "endpoint", None) in streams]
	assert len(routes) == len(streams)
	for route in routes:
		assert get_conn not in set(calls(route.dependant)), route.path


def test_short_lived_node_connection_does_not_open_the_database_during_a_restore(tmp_path):
	from fastapi import HTTPException

	from app.api import nodes_sync
	from app.utils.backup_lock import acquire_restore_guard

	db_path = tmp_path / "wirebuddy.db"

	async def _call():
		await nodes_sync._run_with_short_lived_conn(db_path, lambda conn: None)

	with acquire_restore_guard(tmp_path), pytest.raises(HTTPException) as exc:
		asyncio.run(_call())
	assert exc.value.status_code == 503
	assert not db_path.exists()
