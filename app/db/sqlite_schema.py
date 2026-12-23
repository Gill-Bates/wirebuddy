#!/usr/bin/env python3
#
# app/db/sqlite_schema.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""SQLite schema initialization and bootstrap routines."""

from __future__ import annotations

import logging
import secrets
import sqlite3
import sys

from ..utils.crypto import hash_password
from ..utils.time import utcnow
from ..utils.wireguard_hooks import generated_hooks_outbound_iface
from .sqlite_runtime import transaction

_log = logging.getLogger(__name__)


def _print_bootstrap_credentials(username: str, password: str) -> None:
	"""Write the one-time bootstrap credentials to stdout, bypassing the logging handlers."""
	banner = (
		"\n"
		"======================================================================\n"
		" WireBuddy bootstrap admin (shown once, never stored)\n"
		f"   Username: {username}\n"
		f"   Password: {password}\n"
		" Sign in and change this password to continue.\n"
		"======================================================================\n"
	)
	sys.stdout.write(banner)
	sys.stdout.flush()


_PRAGMA_TABLE_INFO = {
	"auth_tokens": "PRAGMA table_info(auth_tokens)",
	"dashboard_layouts": "PRAGMA table_info(dashboard_layouts)",
	"interfaces": "PRAGMA table_info(interfaces)",
	"login_attempts": "PRAGMA table_info(login_attempts)",
	"node_commands": "PRAGMA table_info(node_commands)",
	"node_interfaces": "PRAGMA table_info(node_interfaces)",
	"nodes": "PRAGMA table_info(nodes)",
	"passkey_challenges": "PRAGMA table_info(passkey_challenges)",
	"passkeys": "PRAGMA table_info(passkeys)",
	"peers": "PRAGMA table_info(peers)",
	"schema_version": "PRAGMA table_info(schema_version)",
	"settings": "PRAGMA table_info(settings)",
	"users": "PRAGMA table_info(users)",
}
_BOOTSTRAP_ADMIN_USERNAME = "admin"
_PRONOUNCEABLE_VOWELS = "aeiou"
_PRONOUNCEABLE_CONSONANTS = "bcdfghjklmnpqrstvwxyz"
_BOOTSTRAP_SPECIALS = "!?#$%&*+-=@"


def _generate_pronounceable_password() -> str:
	"""Generate a short one-time password in 'Tujoza47!' style.

	Pattern: 3 consonant-vowel syllables (6 letters, first one capitalised),
	2 digits and 1 special character from a small, easily typed set (9 chars).
	``must_change_password=1`` forces an immediate change. Randomness comes
	only from the ``secrets`` module.
	"""
	letters = "".join(secrets.choice(_PRONOUNCEABLE_CONSONANTS) + secrets.choice(_PRONOUNCEABLE_VOWELS) for _ in range(3))
	digits = f"{secrets.randbelow(100):02d}"
	return letters.capitalize() + digits + secrets.choice(_BOOTSTRAP_SPECIALS)


# ─────────────────────────────────────────────────────────────────────────────
# Default Settings (called AFTER key validation)
# ─────────────────────────────────────────────────────────────────────────────


def insert_default_settings(conn: sqlite3.Connection) -> None:
	"""Insert factory default settings if not already present.

	MUST be called AFTER validate_secret_key() to avoid key validation failures.
	"""
	now = utcnow()
	with transaction(conn):
		conn.executemany(
			"""
			INSERT OR IGNORE INTO settings (key, value, updated_at)
			VALUES (?, ?, ?)
			""",
			[
				("gui_port", "8000", now),
				("wg_mtu", "1420", now),
				("wg_persistent_keepalive", "25", now),
				("wg_use_psk", "1", now),  # PresharedKey enabled by default
				("traffic_analysis_enabled", "0", now),
			],
		)


# ─────────────────────────────────────────────────────────────────────────────
# Schema Initialization
# ─────────────────────────────────────────────────────────────────────────────


def init_schema(conn: sqlite3.Connection) -> None:
	"""Create tables for a fresh installation, then apply pending migrations.

	Fresh databases are created with the current baseline schema. Existing
	databases are then brought forward via ``_run_migrations``.
	"""
	with transaction(conn, immediate=True):
		# Users table
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS users (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				username TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
				is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
				must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
				otp_secret TEXT,
				otp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (otp_enabled IN (0, 1)),
				otp_recovery_codes TEXT,
				otp_last_used_step INTEGER,
				auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'password_mfa', 'passkey')),
				passkey_enabled INTEGER NOT NULL DEFAULT 0 CHECK (passkey_enabled IN (0, 1)),
				passkey_pending INTEGER NOT NULL DEFAULT 0 CHECK (passkey_pending IN (0, 1)),
				last_login_at timestamp,
				last_login_ip TEXT,
				created_at timestamp NOT NULL
			)
			"""
		)

		# Passkeys table (WebAuthn credentials)
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS passkeys (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				user_id INTEGER NOT NULL,
				credential_id TEXT NOT NULL UNIQUE,
				public_key BLOB NOT NULL,
				sign_count INTEGER NOT NULL DEFAULT 0,
				device_name TEXT,
				transports TEXT,
				created_at TIMESTAMP NOT NULL,
				FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id)")

		# Passkey challenges (ephemeral)
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS passkey_challenges (
				challenge TEXT PRIMARY KEY,
				ceremony_type TEXT NOT NULL CHECK (ceremony_type IN ('registration', 'authentication')),
				user_id INTEGER,
				username TEXT,
				expires_at REAL NOT NULL,
				created_at REAL NOT NULL
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_passkey_challenges_expires ON passkey_challenges(expires_at)")

		# Auth tokens
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS auth_tokens (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				user_id INTEGER NOT NULL,
				token_hash TEXT NOT NULL UNIQUE,
				expires_at timestamp NOT NULL,
				max_expires_at timestamp NOT NULL,
				created_at timestamp NOT NULL,
				FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires_at ON auth_tokens(expires_at)")
		conn.execute("CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_id ON auth_tokens(user_id)")

		# Settings
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS settings (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL,
				updated_at timestamp NOT NULL
			)
			"""
		)

		# Migration framework bookkeeping
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS schema_version (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				version INTEGER NOT NULL DEFAULT 0,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			)
			"""
		)
		conn.execute("INSERT OR IGNORE INTO schema_version (id, version, updated_at) VALUES (1, 0, ?)", (utcnow(),))

		# Login attempts (IP-level brute-force protection)
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS login_attempts (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ip_address TEXT NOT NULL UNIQUE,
				failed_count INTEGER NOT NULL DEFAULT 0,
				last_attempt_at timestamp NOT NULL,
				locked_until timestamp,
				created_at timestamp NOT NULL
			)
			"""
		)

		# WireGuard peers
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS peers (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				public_key TEXT NOT NULL UNIQUE,
				private_key TEXT,
				preshared_key TEXT,
				name TEXT,
				allowed_ips TEXT NOT NULL,
				allowed_ips_mode TEXT NOT NULL DEFAULT 'full',
				client_isolation INTEGER NOT NULL DEFAULT 0,
				peer_address TEXT,
				endpoint TEXT,
				interface TEXT NOT NULL DEFAULT 'wg0',
				is_enabled INTEGER NOT NULL DEFAULT 1,
				use_adblocker INTEGER NOT NULL DEFAULT 1,
				dns_logging_enabled INTEGER NOT NULL DEFAULT 1,
				blocklist_ids TEXT,
				last_client_ip TEXT,
				last_handshake_at INTEGER,
				cumulative_rx INTEGER NOT NULL DEFAULT 0,
				cumulative_tx INTEGER NOT NULL DEFAULT 0,
				last_wg_rx INTEGER NOT NULL DEFAULT 0,
				last_wg_tx INTEGER NOT NULL DEFAULT 0,
				node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
				allow_all_nodes INTEGER NOT NULL DEFAULT 0,
				created_at timestamp NOT NULL,
				updated_at timestamp NOT NULL
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_peers_interface ON peers(interface)")
		conn.execute("CREATE INDEX IF NOT EXISTS idx_peers_peer_address ON peers(peer_address)")
		# idx_peers_node_id is created by _run_migrations() once peers.node_id exists
		# (a pre-node database has the table but not the column yet).
		# Enforce uniqueness for assigned peer VPN address per interface.
		# Hard-fail if duplicates already exist so startup cannot proceed in
		# a schema state that violates uniqueness assumptions.
		duplicate = conn.execute(
			"""
			SELECT interface, peer_address, COUNT(*) AS cnt
			FROM peers
			WHERE peer_address IS NOT NULL
			GROUP BY interface, peer_address
			HAVING COUNT(*) > 1
			LIMIT 1
			"""
		).fetchone()
		if duplicate is None:
			conn.execute(
				"""
				CREATE UNIQUE INDEX IF NOT EXISTS idx_peers_address_interface_unique
				ON peers(peer_address, interface)
				WHERE peer_address IS NOT NULL
				"""
			)
		else:
			raise RuntimeError(
				"Cannot create unique index idx_peers_address_interface_unique: "
				f"duplicate peers(interface, peer_address)=({duplicate[0]!r}, {duplicate[1]!r}) count={duplicate[2]}"
			)

		# WireGuard interfaces
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS interfaces (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL UNIQUE,
				private_key TEXT NOT NULL,
				public_key TEXT NOT NULL,
				address TEXT NOT NULL,
				address6 TEXT,
				listen_port INTEGER NOT NULL DEFAULT 51820,
				client_endpoint_port INTEGER,
				dns TEXT,
				post_up TEXT,
				post_down TEXT,
				hooks_auto INTEGER NOT NULL DEFAULT 0 CHECK (hooks_auto IN (0, 1)),
				is_enabled INTEGER NOT NULL DEFAULT 1,
				show_on_dashboard INTEGER NOT NULL DEFAULT 1,
				created_at timestamp NOT NULL,
				updated_at timestamp NOT NULL
			)
			"""
		)

		# Remote nodes (Master-Node architecture)
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS nodes (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL UNIQUE,
				fqdn TEXT NOT NULL UNIQUE,
				wg_port INTEGER NOT NULL DEFAULT 51820,
				show_on_dashboard INTEGER NOT NULL DEFAULT 1,
				api_secret_hash TEXT NOT NULL,
				cert_fingerprint TEXT,
				status TEXT NOT NULL DEFAULT 'pending'
					CHECK (status IN ('pending', 'online', 'offline', 'error')),
				last_seen timestamp,
				enrolled_at timestamp,
				created_at timestamp NOT NULL,
				config_version TEXT,
				metadata TEXT CHECK (metadata IS NULL OR length(metadata) <= 4096),
				tunnel_peer_id INTEGER REFERENCES peers(id) ON DELETE SET NULL,
				last_metric_seq INTEGER,
				sse_connected_at TIMESTAMP,
				-- Legacy single-slot command field; durable queue lives in node_commands.
				pending_command TEXT
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status)")
		conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen)")
		conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_status_last_seen ON nodes(status, last_seen)")
		# api_secret_hash's unique index is created by _run_migrations() below
		# (always runs, even for a fresh install) via
		# _create_unique_index_if_no_duplicates, the same retroactive-safe
		# pattern used for name/fqdn.

		# Durable node command queue for replay-safe control-plane delivery
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS node_commands (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id TEXT NOT NULL,
				command_type TEXT NOT NULL,
				payload TEXT NOT NULL DEFAULT '{}',
				created_at timestamp NOT NULL,
				delivered_at timestamp,
				acked_at timestamp,
				FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
			)
			"""
		)
		conn.execute("CREATE INDEX IF NOT EXISTS idx_node_commands_pending ON node_commands(node_id, acked_at, delivered_at, created_at)")
		conn.execute("CREATE INDEX IF NOT EXISTS idx_node_commands_acked_at ON node_commands(acked_at)")

		# Per-node WireGuard interface keypairs
		conn.execute(
			"""
			CREATE TABLE IF NOT EXISTS node_interfaces (
				node_id TEXT NOT NULL,
				interface_name TEXT NOT NULL,
				private_key TEXT NOT NULL,
				public_key TEXT NOT NULL,
				created_at timestamp NOT NULL,
				PRIMARY KEY (node_id, interface_name),
				FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
			)
			"""
		)
		_run_migrations(conn)


def _get_columns(conn: sqlite3.Connection, table: str) -> set[str]:
	"""Return the set of column names currently defined on *table*."""
	if table not in _PRAGMA_TABLE_INFO:
		raise ValueError(f"Unknown table: {table!r}")
	return {row[1] for row in conn.execute(_PRAGMA_TABLE_INFO[table])}


def _index_exists(conn: sqlite3.Connection, index_name: str) -> bool:
	"""Return True when an index already exists."""
	row = conn.execute(
		"SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ? LIMIT 1",
		(index_name,),
	).fetchone()
	return row is not None


def _add_column_if_missing(
	conn: sqlite3.Connection,
	*,
	table: str,
	column: str,
	definition: str,
	existing_columns: set[str],
	log_message: str,
) -> bool:
	"""Add a column if absent.

	Returns ``True`` when the column was added so callers can update any local
	column snapshot explicitly.
	"""
	if column in existing_columns:
		return False
	_log.info(log_message)
	conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
	return True


def _find_duplicate_value(
	conn: sqlite3.Connection,
	*,
	table: str,
	column: str,
) -> sqlite3.Row | None:
	"""Return one duplicate value for ``table.column`` if present."""
	return conn.execute(
		f"""
		SELECT {column} AS value, COUNT(*) AS cnt
		FROM {table}
		WHERE {column} IS NOT NULL
		GROUP BY {column}
		HAVING COUNT(*) > 1
		LIMIT 1
		"""
	).fetchone()


def _create_unique_index_if_no_duplicates(
	conn: sqlite3.Connection,
	*,
	table: str,
	column: str,
	ddl: str,
	label: str,
) -> None:
	"""Create a unique index and fail hard when duplicate data exists."""
	if _index_exists(conn, label):
		return
	duplicate = _find_duplicate_value(conn, table=table, column=column)
	if duplicate is not None:
		raise RuntimeError(f"Cannot create unique index {label}: duplicate {table}.{column}={duplicate['value']!r} count={duplicate['cnt']}")
	conn.execute(ddl)


def _migrate_interface_hooks_auto(conn: sqlite3.Connection) -> None:
	"""Add ``interfaces.hooks_auto`` and flag rows whose hooks are exactly the generated defaults.

	The flag is only decided in the run that adds the column; a row whose hooks
	differ in any character stays 0 and is treated as user-defined.
	"""
	if not _add_column_if_missing(
		conn,
		table="interfaces",
		column="hooks_auto",
		definition="INTEGER NOT NULL DEFAULT 0 CHECK (hooks_auto IN (0, 1))",
		existing_columns=_get_columns(conn, "interfaces"),
		log_message="Migrating interfaces table: adding hooks_auto flag for generated hooks",
	):
		return
	rows = conn.execute("SELECT id, address, address6, post_up, post_down FROM interfaces").fetchall()
	for row_id, address, address6, post_up, post_down in rows:
		if generated_hooks_outbound_iface(address, address6, post_up, post_down) is not None:
			conn.execute("UPDATE interfaces SET hooks_auto = 1 WHERE id = ?", (row_id,))


def _run_migrations(conn: sqlite3.Connection) -> None:
	"""Apply schema migrations for existing databases.

	These migrations handle columns/tables added after initial release.
	Safe to run multiple times (idempotent).

	Must be called within an IMMEDIATE transaction to prevent concurrent schema
	modifications and partial migration state.
	"""
	if not conn.in_transaction:
		raise RuntimeError("_run_migrations must run inside an active transaction")

	users_columns = _get_columns(conn, "users")
	_add_column_if_missing(
		conn,
		table="users",
		column="must_change_password",
		definition="INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1))",
		existing_columns=users_columns,
		log_message="Migrating users table: adding must_change_password column",
	)

	_add_column_if_missing(
		conn,
		table="users",
		column="otp_last_used_step",
		definition="INTEGER",
		existing_columns=users_columns,
		log_message="Migrating users table: adding otp_last_used_step column",
	)

	existing_columns = _get_columns(conn, "peers")
	if _add_column_if_missing(
		conn,
		table="peers",
		column="dns_logging_enabled",
		definition="INTEGER NOT NULL DEFAULT 1",
		existing_columns=existing_columns,
		log_message="Migrating peers table: adding dns_logging_enabled column",
	):
		existing_columns.add("dns_logging_enabled")

	if _add_column_if_missing(
		conn,
		table="peers",
		column="node_id",
		definition="TEXT REFERENCES nodes(id) ON DELETE SET NULL",
		existing_columns=existing_columns,
		log_message="Migrating peers table: adding node_id column for Master-Node architecture",
	):
		existing_columns.add("node_id")
	if "node_id" in existing_columns:
		conn.execute("CREATE INDEX IF NOT EXISTS idx_peers_node_id ON peers(node_id)")

	if _add_column_if_missing(
		conn,
		table="peers",
		column="allow_all_nodes",
		definition="INTEGER NOT NULL DEFAULT 0",
		existing_columns=existing_columns,
		log_message="Migrating peers table: adding allow_all_nodes for multi-node roaming",
	):
		existing_columns.add("allow_all_nodes")

	nodes_columns = _get_columns(conn, "nodes")
	if _add_column_if_missing(
		conn,
		table="nodes",
		column="tunnel_peer_id",
		definition="INTEGER REFERENCES peers(id) ON DELETE SET NULL",
		existing_columns=nodes_columns,
		log_message="Migrating nodes table: adding tunnel_peer_id for Node→Master DNS tunnel",
	):
		nodes_columns.add("tunnel_peer_id")
	if _add_column_if_missing(
		conn,
		table="nodes",
		column="last_metric_seq",
		definition="INTEGER",
		existing_columns=nodes_columns,
		log_message="Migrating nodes table: adding last_metric_seq for reliable metric delivery",
	):
		nodes_columns.add("last_metric_seq")
	if _add_column_if_missing(
		conn,
		table="nodes",
		column="sse_connected_at",
		definition="TIMESTAMP",
		existing_columns=nodes_columns,
		log_message="Migrating nodes table: adding sse_connected_at for multi-worker SSE tracking",
	):
		nodes_columns.add("sse_connected_at")
	if _add_column_if_missing(
		conn,
		table="nodes",
		column="pending_command",
		definition="TEXT",
		existing_columns=nodes_columns,
		log_message="Migrating nodes table: adding legacy pending_command compatibility column",
	):
		nodes_columns.add("pending_command")
	if _add_column_if_missing(
		conn,
		table="nodes",
		column="show_on_dashboard",
		definition="INTEGER NOT NULL DEFAULT 1",
		existing_columns=nodes_columns,
		log_message="Migrating nodes table: adding show_on_dashboard visibility flag",
	):
		nodes_columns.add("show_on_dashboard")

	_migrate_interface_hooks_auto(conn)

	_create_unique_index_if_no_duplicates(
		conn,
		table="nodes",
		column="name",
		ddl="CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_name_unique ON nodes(name)",
		label="idx_nodes_name_unique",
	)
	_create_unique_index_if_no_duplicates(
		conn,
		table="nodes",
		column="fqdn",
		ddl="CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_fqdn_unique ON nodes(fqdn)",
		label="idx_nodes_fqdn_unique",
	)
	# A shared api_secret_hash would let get_node_by_api_secret() authenticate
	# a request as the wrong node (fetchone() picks one of several matches
	# arbitrarily); a shared tunnel_peer_id would let deleting one node's
	# tunnel peer silently break another node's DNS tunnel. Both should be
	# structurally impossible, not just conventionally avoided by callers.
	_create_unique_index_if_no_duplicates(
		conn,
		table="nodes",
		column="api_secret_hash",
		ddl="CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_api_secret_hash_unique ON nodes(api_secret_hash)",
		label="idx_nodes_api_secret_hash_unique",
	)
	_create_unique_index_if_no_duplicates(
		conn,
		table="nodes",
		column="tunnel_peer_id",
		ddl=("CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_tunnel_peer_unique ON nodes(tunnel_peer_id) WHERE tunnel_peer_id IS NOT NULL"),
		label="idx_nodes_tunnel_peer_unique",
	)

	# Per-user dashboard layout: one row per widget. The CHECKs mirror the API validation
	# (x 0..11, w 1..12, x+w<=12, h 1..100, y+h<=1000 = DASHBOARD_MAX_Y in sqlite_dashboard.py).
	conn.execute(
		"""
		CREATE TABLE IF NOT EXISTS dashboard_layouts (
			user_id INTEGER NOT NULL,
			widget_id TEXT NOT NULL CHECK (length(widget_id) BETWEEN 1 AND 64),
			position INTEGER NOT NULL CHECK (position >= 0),
			x INTEGER NOT NULL CHECK (x BETWEEN 0 AND 11),
			y INTEGER NOT NULL CHECK (y >= 0),
			w INTEGER NOT NULL CHECK (w BETWEEN 1 AND 12),
			h INTEGER NOT NULL CHECK (h BETWEEN 1 AND 100),
			visible INTEGER NOT NULL DEFAULT 1 CHECK (visible IN (0, 1)),
			layout_version INTEGER NOT NULL DEFAULT 1 CHECK (layout_version = 1),
			PRIMARY KEY (user_id, widget_id),
			CHECK (x + w <= 12),
			CHECK (y + h <= 1000),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)
		"""
	)
	# Layouts used to be JSON blobs in settings; move them once (invalid/orphaned ones are dropped).
	from .sqlite_dashboard import migrate_dashboard_layouts_from_settings

	migrate_dashboard_layouts_from_settings(conn)


def ensure_default_admin(conn: sqlite3.Connection) -> bool:
	"""Create a default admin user on first boot when no users exist.

	Generates a random pronounceable password, stores it hashed with
	``must_change_password = 1`` and prints the one-time plaintext credentials
	to stdout once the insert is committed. They never reach the logging
	handlers and are not persisted anywhere.

	Uses ``transaction(immediate=True)`` to safely serialise against
	concurrent workers without standalone BEGIN/commit/rollback calls.
	"""
	password: str | None = None
	try:
		with transaction(conn, immediate=True):
			(count,) = conn.execute("SELECT COUNT(*) FROM users").fetchone()
			if count == 0:
				password = _generate_pronounceable_password()
				conn.execute(
					"""
					INSERT INTO users
						(username, password_hash, is_admin, is_active, must_change_password, created_at)
					VALUES (?, ?, 1, 1, 1, ?)
					""",
					(_BOOTSTRAP_ADMIN_USERNAME, hash_password(password), utcnow()),
				)
	except sqlite3.IntegrityError:
		_log.debug("Default admin insert skipped because a user already exists")
		return False
	if password is None:
		return False
	_print_bootstrap_credentials(_BOOTSTRAP_ADMIN_USERNAME, password)
	_log.info("Bootstrap admin '%s' created; the one-time password was printed to the console", _BOOTSTRAP_ADMIN_USERNAME)
	return True
