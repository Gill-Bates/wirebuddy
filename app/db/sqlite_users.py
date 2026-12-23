#!/usr/bin/env python3
#
# app/db/sqlite_users.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""User CRUD and profile-related operations."""

from __future__ import annotations

import enum
import logging
import sqlite3

from ..utils import vault
from ..utils.config import get_config
from ..utils.crypto import hash_password
from ..utils.time import utcnow
from .sqlite_auth import delete_user_tokens
from .sqlite_runtime import transaction

_log = logging.getLogger(__name__)

_USER_LIST_COLUMNS = """
	id,
	username,
	is_admin,
	is_active,
	must_change_password,
	CASE WHEN otp_secret IS NOT NULL THEN 1 ELSE 0 END AS otp_secret,
	otp_enabled,
	auth_method,
	passkey_enabled,
	passkey_pending,
	created_at,
	last_login_at,
	last_login_ip
"""


class UpdateResult(enum.Enum):
	"""Result of user update operations."""

	SUCCESS = "success"
	NOT_FOUND = "not_found"
	CONFLICT = "conflict"
	LAST_ADMIN = "last_admin"


class LastAdminError(Exception):
	"""Raised when attempting to remove/demote the last admin."""


# ---------------------------------------------------------------------------
# OTP Secret Encryption Helpers
# ---------------------------------------------------------------------------


def _encrypt_otp_secret(secret: str, pepper: str | None = None) -> str:
	"""Encrypt OTP secret for storage at rest."""
	pepper = pepper if pepper is not None else get_config().secret_key
	return vault.encrypt(secret, pepper)


def decrypt_otp_secret(encrypted: str | None, pepper: str | None = None) -> str | None:
	"""Decrypt OTP secret from storage. Returns None if not set."""
	pepper = pepper if pepper is not None else get_config().secret_key
	return vault.decrypt_required(encrypted, pepper)


# ---------------------------------------------------------------------------
# User operations
# ---------------------------------------------------------------------------


def get_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
	"""Get a user by username (case-insensitive).

	Note: create_user normalizes usernames to lowercase, so we can use
	a simple equality check instead of LOWER() to allow index use.
	"""
	cur = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
	return cur.fetchone()


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
	"""Get a user by ID."""
	cur = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
	return cur.fetchone()


def is_account_unchanged(conn: sqlite3.Connection, user: sqlite3.Row) -> bool:
	"""Return True if *user* is still active with the password it was authenticated against.

	Call inside the write transaction that grants access, so no reset can slip in between.
	"""
	current = get_user_by_id(conn, user["id"])
	return current is not None and bool(current["is_active"]) and current["password_hash"] == user["password_hash"]


def get_all_users(conn: sqlite3.Connection) -> list[sqlite3.Row]:
	"""Get all users for admin list views without loading stored secrets."""
	cur = conn.execute(f"SELECT {_USER_LIST_COLUMNS} FROM users ORDER BY username")
	return cur.fetchall()


def get_enabled_otp_recovery_sets(conn: sqlite3.Connection) -> dict[int, str]:
	"""Return the stored recovery value per user with 2FA enabled, for server-side format checks only."""
	cur = conn.execute("SELECT id, otp_recovery_codes FROM users WHERE otp_enabled = 1 AND otp_recovery_codes IS NOT NULL")
	return {int(row["id"]): str(row["otp_recovery_codes"]) for row in cur.fetchall()}


def count_admins(conn: sqlite3.Connection) -> int:
	"""Count the number of active admin users."""
	cur = conn.execute("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND is_active = 1")
	return cur.fetchone()[0]


def create_user(
	conn: sqlite3.Connection,
	username: str,
	password: str,
	is_admin: bool = False,
) -> int | None:
	"""Create a new user and return the user ID.

	Returns:
		User ID on success, None if username already exists.

	Raises:
		ValueError: If username or password is empty/blank.
	"""
	normalized_username = username.strip().lower()
	if not normalized_username:
		raise ValueError("Username must not be blank")
	if not password:
		raise ValueError("Password must not be blank")

	# Hash outside the write transaction: the KDF is deliberately expensive and
	# must not hold the SQLite writer lock while it runs.
	password_hash = hash_password(password)
	now = utcnow()
	try:
		with transaction(conn):
			cur = conn.execute(
				"""
				INSERT INTO users (username, password_hash, is_admin, is_active, created_at)
				VALUES (?, ?, ?, 1, ?)
				""",
				(normalized_username, password_hash, int(is_admin), now),
			)
			row_id = cur.lastrowid
			if row_id is None:
				raise RuntimeError("INSERT did not return a rowid")
			return row_id
	except sqlite3.IntegrityError:
		return None


def update_user(
	conn: sqlite3.Connection,
	user_id: int,
	username: str | None = None,
	password: str | None = None,
	is_admin: bool | None = None,
	is_active: bool | None = None,
	must_change_password: bool | None = None,
) -> UpdateResult:
	"""Update a user.

	Returns:
		UpdateResult.SUCCESS: User updated
		UpdateResult.NOT_FOUND: User ID does not exist
		UpdateResult.CONFLICT: Username already taken
		UpdateResult.LAST_ADMIN: Cannot demote/deactivate last admin
	"""
	# Hash outside the write transaction (only when a password is supplied): the
	# KDF is deliberately expensive and must not hold the SQLite writer lock.
	password_hash: str | None = None
	if password is not None:
		if not password:
			raise ValueError("Password must not be blank")
		password_hash = hash_password(password)

	try:
		with transaction(conn, immediate=True):
			user = get_user_by_id(conn, user_id)
			if not user:
				return UpdateResult.NOT_FOUND

			if is_admin is not None and type(is_admin) is not bool:
				raise ValueError("is_admin must be a boolean")
			if is_active is not None and type(is_active) is not bool:
				raise ValueError("is_active must be a boolean")

			# Last-admin protection: prevent demoting or deactivating the last admin
			is_currently_admin = bool(user["is_admin"]) and bool(user["is_active"])
			will_lose_admin = (is_admin is False) or (is_active is False)
			if is_currently_admin and will_lose_admin and count_admins(conn) <= 1:
				return UpdateResult.LAST_ADMIN

			updates = []
			params = []

			if username is not None:
				normalized = username.strip().lower()
				if not normalized:
					raise ValueError("Username must not be blank")
				updates.append("username = ?")
				params.append(normalized)
			if password is not None:
				updates.append("password_hash = ?")
				params.append(password_hash)
			if is_admin is not None:
				updates.append("is_admin = ?")
				params.append(int(is_admin))
			if is_active is not None:
				updates.append("is_active = ?")
				params.append(int(is_active))
			if must_change_password is not None:
				updates.append("must_change_password = ?")
				params.append(int(must_change_password))

			if not updates:
				return UpdateResult.SUCCESS

			params.append(user_id)
			sql = f"UPDATE users SET {', '.join(updates)} WHERE id = ?"

			cur = conn.execute(sql, params)
			if cur.rowcount == 0:
				return UpdateResult.NOT_FOUND
			# A password change must revoke stolen sessions (backstop; app/api/users.py has its own helper).
			# Deactivation must too: tokens only look dead while is_active=0 and would revive on re-enable.
			if password is not None or is_active is False:
				delete_user_tokens(conn, user_id)
			return UpdateResult.SUCCESS
	except sqlite3.IntegrityError:
		return UpdateResult.CONFLICT


def delete_user(conn: sqlite3.Connection, user_id: int) -> bool:
	"""Delete a user. Returns True if user was found and deleted.

	Raises:
		LastAdminError: If this is the last active admin user.
	"""
	with transaction(conn, immediate=True):
		# Last-admin protection
		user = get_user_by_id(conn, user_id)
		if user and bool(user["is_admin"]) and bool(user["is_active"]) and count_admins(conn) <= 1:
			raise LastAdminError("Cannot delete the last admin user")
		cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
		return cur.rowcount > 0


def update_last_login(conn: sqlite3.Connection, user_id: int, ip_address: str) -> bool:
	"""Update the last login timestamp and IP for a user.

	Returns:
		True if user was found and updated, False otherwise.
	"""
	now = utcnow()
	with transaction(conn):
		cur = conn.execute(
			"UPDATE users SET last_login_at = ?, last_login_ip = ? WHERE id = ?",
			(now, ip_address, user_id),
		)
		return cur.rowcount > 0


def set_user_otp_secret(conn: sqlite3.Connection, user_id: int, otp_secret: str) -> bool:
	"""Set OTP secret (encrypted at rest) and keep OTP disabled until confirmation."""
	encrypted_secret = _encrypt_otp_secret(otp_secret)
	with transaction(conn):
		cur = conn.execute(
			"""
			UPDATE users
			SET otp_secret = ?, otp_enabled = 0, otp_recovery_codes = NULL,
				otp_last_used_step = NULL
			WHERE id = ?
			""",
			(encrypted_secret, user_id),
		)
		return cur.rowcount > 0


def consume_otp_step(conn: sqlite3.Connection, user_id: int, step: int) -> bool:
	"""Atomically record a TOTP step; False if it is not newer than the last one.

	A single conditional UPDATE keeps concurrent replays of the same code from
	both succeeding.
	"""
	with transaction(conn):
		cur = conn.execute(
			"""
			UPDATE users
			SET otp_last_used_step = ?
			WHERE id = ? AND (otp_last_used_step IS NULL OR otp_last_used_step < ?)
			""",
			(step, user_id, step),
		)
		return cur.rowcount > 0


def confirm_user_otp(conn: sqlite3.Connection, user_id: int, otp_recovery_codes: str) -> bool:
	"""Enable OTP and persist fresh recovery codes; False if already enabled or no secret.

	The otp_enabled = 0 guard keeps two concurrent confirmations from both winning.
	"""
	with transaction(conn):
		cur = conn.execute(
			"""
			UPDATE users
			SET otp_enabled = 1, otp_recovery_codes = ?
			WHERE id = ? AND otp_secret IS NOT NULL AND otp_enabled = 0
			""",
			(otp_recovery_codes, user_id),
		)
		return cur.rowcount > 0


def update_user_recovery_codes_if_current(
	conn: sqlite3.Connection,
	user_id: int,
	*,
	previous_codes: str,
	new_codes: str,
) -> bool:
	"""Consume recovery codes only if the stored JSON still matches."""
	with transaction(conn, immediate=True):
		cur = conn.execute(
			"""
			UPDATE users
			SET otp_recovery_codes = ?
			WHERE id = ? AND otp_recovery_codes = ?
			""",
			(new_codes, user_id, previous_codes),
		)
		return cur.rowcount > 0


def disable_user_otp(conn: sqlite3.Connection, user_id: int) -> bool:
	"""Disable OTP and clear all OTP-related fields."""
	with transaction(conn):
		cur = conn.execute(
			"""
			UPDATE users
			SET otp_enabled = 0, otp_secret = NULL, otp_recovery_codes = NULL,
				otp_last_used_step = NULL,
				auth_method = CASE
					WHEN auth_method <> 'password_mfa' THEN auth_method
					WHEN passkey_enabled = 1 THEN 'passkey'
					ELSE 'password'
				END
			WHERE id = ?
			""",
			(user_id,),
		)
		return cur.rowcount > 0


def reset_admin_access(conn: sqlite3.Connection, user_id: int, username: str, password_hash: str) -> None:
	"""Replace every way of signing in to one account with a temporary password.

	Also clears all login lockouts, because the locked-out address is not known. Offline use only.
	"""
	with transaction(conn):
		disable_user_otp(conn, user_id)
		disable_user_passkeys(conn, user_id)
		conn.execute(
			"""
			UPDATE users
			SET password_hash = ?, must_change_password = 1, auth_method = 'password', passkey_pending = 0
			WHERE id = ?
			""",
			(password_hash, user_id),
		)
		conn.execute("DELETE FROM passkey_challenges WHERE user_id = ? OR username = ?", (user_id, username))
		conn.execute("DELETE FROM login_attempts")
		delete_user_tokens(conn, user_id)


# ---------------------------------------------------------------------------
# Authentication State Management
# ---------------------------------------------------------------------------

# Valid authentication methods
_VALID_AUTH_METHODS = {"password", "password_mfa", "passkey"}


def update_user_auth_method(
	conn: sqlite3.Connection,
	user_id: int,
	auth_method: str,
	passkey_enabled: bool,
) -> bool:
	"""Update user's authentication method.

	Args:
		conn: Open SQLite connection
		user_id: User ID
		auth_method: 'password', 'password_mfa', or 'passkey'
		passkey_enabled: Whether passkey login is enabled

	Raises:
		ValueError: If auth_method is not valid
	"""
	if auth_method not in _VALID_AUTH_METHODS:
		raise ValueError(f"Invalid auth_method: {auth_method!r}")

	with transaction(conn):
		cur = conn.execute(
			"""
			UPDATE users
			SET auth_method = ?, passkey_enabled = ?
			WHERE id = ?
			""",
			(auth_method, 1 if passkey_enabled else 0, user_id),
		)
		_log.debug(
			"Updated auth method for user_id=%d: %s (passkey_enabled=%s)",
			user_id,
			auth_method,
			passkey_enabled,
		)
		return cur.rowcount > 0


def set_passkey_pending(conn: sqlite3.Connection, user_id: int, pending: bool) -> bool:
	"""Set passkey_pending flag for a user (admin enables passkey onboarding).

	Args:
		conn: Database connection
		user_id: User ID
		pending: True to mark user for passkey setup, False to clear

	Returns:
		True if user was updated, False if user not found
	"""
	with transaction(conn):
		cur = conn.execute(
			"UPDATE users SET passkey_pending = ? WHERE id = ?",
			(1 if pending else 0, user_id),
		)
		if cur.rowcount > 0:
			_log.info("Set passkey_pending=%s for user_id=%d", pending, user_id)
			return True
		return False


def clear_passkey_onboarding(conn: sqlite3.Connection, user_id: int) -> None:
	"""Clear passkey_pending and set passkey_enabled after successful registration.

	Called after user completes passkey registration during onboarding.
	"""
	with transaction(conn):
		conn.execute(
			"""
			UPDATE users
			SET passkey_pending = 0, passkey_enabled = 1, auth_method = 'passkey'
			WHERE id = ?
			""",
			(user_id,),
		)
		_log.info("Completed passkey onboarding for user_id=%d", user_id)


def disable_user_passkeys(conn: sqlite3.Connection, user_id: int) -> int:
	"""Disable passkey authentication for a user and delete all passkeys.

	Returns:
		Number of passkeys deleted
	"""
	with transaction(conn):
		cur = conn.execute("DELETE FROM passkeys WHERE user_id = ?", (user_id,))
		deleted = cur.rowcount

		# Reset user state
		conn.execute(
			"""
			UPDATE users
			SET passkey_enabled = 0, passkey_pending = 0,
			    auth_method = CASE WHEN otp_enabled = 1 THEN 'password_mfa' ELSE 'password' END
			WHERE id = ?
			""",
			(user_id,),
		)
		_log.info("Disabled passkeys for user_id=%d, deleted %d passkey(s)", user_id, deleted)
		return deleted
