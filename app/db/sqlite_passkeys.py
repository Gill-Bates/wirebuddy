#!/usr/bin/env python3
#
# app/db/sqlite_passkeys.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Passkey (WebAuthn credential) database operations."""

from __future__ import annotations

import hashlib
import logging
import sqlite3
import time

from gillbates_auth_toolkit import DEFAULT_CHALLENGE_TTL_SECONDS

from ..utils.time import utcnow
from .sqlite_runtime import transaction

_log = logging.getLogger(__name__)

_CEREMONY_TYPES = frozenset({"registration", "authentication"})


def get_passkeys_for_user(conn: sqlite3.Connection, user_id: int) -> list[sqlite3.Row]:
	"""Get all passkeys for a user."""
	if conn.row_factory is not sqlite3.Row:
		raise TypeError("row_factory must be sqlite3.Row")
	cur = conn.execute(
		"""
		SELECT id, user_id, credential_id, public_key, sign_count,
			   device_name, transports, created_at
		FROM passkeys
		WHERE user_id = ?
		ORDER BY created_at DESC
		""",
		(user_id,),
	)
	return cur.fetchall()


def get_passkey_by_credential_id(
	conn: sqlite3.Connection,
	credential_id: str,
) -> sqlite3.Row | None:
	"""Get a passkey by credential ID (for usernameless login)."""
	if conn.row_factory is not sqlite3.Row:
		raise TypeError("row_factory must be sqlite3.Row")
	cur = conn.execute(
		"""
		SELECT p.id, p.user_id, p.credential_id, p.public_key, p.sign_count,
			   p.device_name, p.transports, p.created_at,
			   u.username, u.is_active, u.auth_method, u.passkey_enabled
		FROM passkeys p
		JOIN users u ON p.user_id = u.id
		WHERE p.credential_id = ?
		""",
		(credential_id,),
	)
	return cur.fetchone()


def create_passkey(
	conn: sqlite3.Connection,
	user_id: int,
	credential_id: str,
	public_key: bytes,
	sign_count: int,
	device_name: str | None = None,
	transports: str | None = None,
) -> int:
	"""Create a new passkey credential.

	Returns:
		The new passkey ID.

	Raises:
		ValueError: If credential_id is already registered, or sign_count is negative
		sqlite3.IntegrityError: For any other constraint violation (for example an
			unknown user_id), unchanged
	"""
	if type(sign_count) is not int or sign_count < 0:
		raise ValueError("sign_count must be a non-negative integer")
	now = utcnow()
	with transaction(conn):
		try:
			cur = conn.execute(
				"""
				INSERT INTO passkeys (user_id, credential_id, public_key, sign_count,
									  device_name, transports, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				""",
				(user_id, credential_id, public_key, sign_count, device_name, transports, now),
			)
		except sqlite3.IntegrityError as e:
			if e.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE" or "passkeys.credential_id" not in str(e):
				raise
			_log.warning("Passkey creation failed for user_id=%d: %s", user_id, e)
			raise ValueError("Credential ID already registered") from e

		row_id = cur.lastrowid

		_log.info(
			"Passkey created: id=%d user_id=%d device=%s",
			row_id,
			user_id,
			device_name or "unnamed",
		)
		return row_id


def update_passkey_sign_count(
	conn: sqlite3.Connection,
	passkey_id: int,
	new_sign_count: int,
) -> None:
	"""Update the sign count for replay protection.

	Enforces monotonicity: a non-zero new_sign_count must be greater than the
	current value. A new value of 0 is accepted only while the stored count is
	also 0 (authenticators that never increment).

	Raises:
		ValueError: If new_sign_count is not a non-negative integer, or if a sign
			count regression is detected (potential cloned authenticator)
	"""
	if type(new_sign_count) is not int or new_sign_count < 0:
		raise ValueError("new_sign_count must be a non-negative integer")
	with transaction(conn):
		if new_sign_count == 0:
			existing = conn.execute("SELECT sign_count FROM passkeys WHERE id = ?", (passkey_id,)).fetchone()
			if existing is None:
				raise ValueError(f"Passkey {passkey_id} not found")
			if existing[0] > 0:
				_log.error(
					"Sign count regression blocked for passkey_id=%d: current=%d, attempted=0",
					passkey_id,
					existing[0],
				)
				raise ValueError(f"Sign count regression blocked for passkey {passkey_id}")
			_log.debug("Sign count is 0 for passkey_id=%d (non-incrementing authenticator)", passkey_id)
			return

		cur = conn.execute(
			"UPDATE passkeys SET sign_count = ? WHERE id = ? AND sign_count < ?",
			(new_sign_count, passkey_id, new_sign_count),
		)
		if cur.rowcount == 0:
			existing = conn.execute("SELECT sign_count FROM passkeys WHERE id = ?", (passkey_id,)).fetchone()
			if existing is None:
				raise ValueError(f"Passkey {passkey_id} not found")

			_log.error(
				"Sign count regression blocked for passkey_id=%d: current=%d, attempted=%d",
				passkey_id,
				existing[0],
				new_sign_count,
			)
			raise ValueError(f"Sign count regression blocked for passkey {passkey_id}")
		_log.debug("Sign count updated for passkey_id=%d: %d", passkey_id, new_sign_count)


def delete_passkey(conn: sqlite3.Connection, passkey_id: int, user_id: int) -> bool:
	"""Delete a passkey by ID, scoped to the owning user.

	Args:
		conn: Open SQLite connection
		passkey_id: The passkey ID to delete
		user_id: The user ID that owns the passkey (ownership verification)

	Returns:
		True if deleted, False if not found or not owned by user.
	"""
	# Read-then-write: a deferred transaction can fail with SQLITE_BUSY_SNAPSHOT on upgrade.
	with transaction(conn, immediate=True):
		existing = conn.execute("SELECT user_id FROM passkeys WHERE id = ?", (passkey_id,)).fetchone()

		if existing is None:
			_log.warning("Passkey delete: id=%d not found (user_id=%d)", passkey_id, user_id)
			return False

		if existing[0] != user_id:
			_log.error("Passkey delete: ownership mismatch id=%d owner=%d requester=%d", passkey_id, existing[0], user_id)
			return False

		cur = conn.execute("DELETE FROM passkeys WHERE id = ? AND user_id = ?", (passkey_id, user_id))
		if cur.rowcount != 1:
			_log.error("Passkey delete: delete failed id=%d user_id=%d", passkey_id, user_id)
			return False
		_log.info("Passkey deleted: id=%d user_id=%d", passkey_id, user_id)
		return True


def count_user_passkeys(conn: sqlite3.Connection, user_id: int) -> int:
	"""Count passkeys for a user."""
	cur = conn.execute(
		"SELECT COUNT(*) FROM passkeys WHERE user_id = ?",
		(user_id,),
	)
	return cur.fetchone()[0]


def any_passkeys_exist(conn: sqlite3.Connection) -> bool:
	"""Check if any passkeys exist in the system."""
	cur = conn.execute("SELECT EXISTS(SELECT 1 FROM passkeys)")
	return bool(cur.fetchone()[0])


def get_credential_ids_for_user(conn: sqlite3.Connection, user_id: int) -> list[str]:
	"""Get all credential IDs for a user (for exclude list during registration)."""
	cur = conn.execute(
		"SELECT credential_id FROM passkeys WHERE user_id = ?",
		(user_id,),
	)
	return [row[0] for row in cur.fetchall()]


# ---------------------------------------------------------------------------
# Passkey Challenge Storage (SQLite-backed)
# ---------------------------------------------------------------------------

# Challenge TTL in seconds
_CHALLENGE_TTL_SECONDS = DEFAULT_CHALLENGE_TTL_SECONDS
_MAX_CHALLENGE_LENGTH = 1024


def _validate_challenge(challenge: str) -> str:
	"""Validate basic challenge size and emptiness before storage or lookup."""
	challenge = str(challenge or "").strip()
	if not challenge:
		raise ValueError("challenge must not be empty")
	if len(challenge.encode("utf-8")) > _MAX_CHALLENGE_LENGTH:
		raise ValueError("challenge too large")
	return challenge


def store_challenge(
	conn: sqlite3.Connection,
	challenge: str,
	ceremony_type: str,
	user_id: int | None,
	username: str | None,
) -> None:
	"""Store a WebAuthn challenge in the database.

	Args:
		conn: Open SQLite connection
		challenge: Base64url-encoded challenge string
		ceremony_type: 'registration' or 'authentication'
		user_id: User ID (required for registration, optional for auth)
		username: Username (required for registration)

	Raises:
		ValueError: If ceremony_type is invalid
		sqlite3.IntegrityError: If challenge already exists (replay)
	"""
	challenge = _validate_challenge(challenge)

	if ceremony_type not in _CEREMONY_TYPES:
		raise ValueError(f"Invalid ceremony_type: {ceremony_type}")
	if ceremony_type == "registration":
		if not isinstance(user_id, int) or user_id <= 0:
			raise ValueError("registration challenge requires a valid user_id")
		if not str(username or "").strip():
			raise ValueError("registration challenge requires a username")

	now = time.time()
	expires_at = now + _CHALLENGE_TTL_SECONDS

	with transaction(conn):
		conn.execute(
			"""
			INSERT INTO passkey_challenges (challenge, ceremony_type, user_id, username, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?)
			""",
			(challenge, ceremony_type, user_id, username, expires_at, now),
		)

	_log.debug(
		"Stored %s challenge for user_id=%s (expires in %ds)",
		ceremony_type,
		user_id,
		_CHALLENGE_TTL_SECONDS,
	)


def consume_challenge(
	conn: sqlite3.Connection,
	challenge: str,
	expected_ceremony_type: str,
) -> tuple[int | None, str | None]:
	"""Consume a WebAuthn challenge from the database.

	Args:
		conn: Open SQLite connection
		challenge: Base64url-encoded challenge string
		expected_ceremony_type: 'registration' or 'authentication'

	Returns:
		(user_id, username) tuple. user_id may be None for usernameless auth.

	Raises:
		KeyError: If challenge not found (expired, used, or invalid)
		ValueError: If ceremony_type doesn't match
	"""
	challenge = _validate_challenge(challenge)
	if expected_ceremony_type not in _CEREMONY_TYPES:
		raise ValueError(f"Invalid ceremony_type: {expected_ceremony_type}")
	now = time.time()

	with transaction(conn, immediate=True):
		row = conn.execute(
			"""
			SELECT ceremony_type, user_id, username
			FROM passkey_challenges
			WHERE challenge = ? AND expires_at > ?
			""",
			(challenge, now),
		).fetchone()

		if not row:
			challenge_ref = hashlib.sha256(challenge.encode()).hexdigest()[:12]
			_log.warning("Challenge not found (expired or already consumed): ref=%s", challenge_ref)
			raise KeyError("Challenge not found")

		ceremony_type, user_id, username = row
		if ceremony_type != expected_ceremony_type:
			_log.error(
				"Challenge ceremony type mismatch: expected %s, got %s",
				expected_ceremony_type,
				ceremony_type,
			)
			raise ValueError(f"Challenge was not issued for {expected_ceremony_type}")

		cur = conn.execute(
			"""
			DELETE FROM passkey_challenges
			WHERE challenge = ? AND ceremony_type = ? AND expires_at > ?
			RETURNING user_id, username
			""",
			(challenge, expected_ceremony_type, now),
		)
		consumed = cur.fetchone()
		if not consumed:
			challenge_ref = hashlib.sha256(challenge.encode()).hexdigest()[:12]
			_log.warning("Challenge not found (expired or already consumed): ref=%s", challenge_ref)
			raise KeyError("Challenge not found")

		_log.info("Consumed %s challenge for user_id=%s", ceremony_type, user_id)
	return (user_id, username)
