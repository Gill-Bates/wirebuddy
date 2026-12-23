#!/usr/bin/env python3
#
# app/utils/enrollment_keys.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Master-side storage of the Ed25519 enrollment-token signing key.

The 32-byte seed lives in the ``settings`` table, vault-encrypted with
``WIREBUDDY_SECRET_KEY`` (so it is part of every v2 backup and useless without
that secret). It is never written unencrypted, logged or returned by an API.
Nodes never call into this module.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..db.sqlite_runtime import transaction
from ..db.sqlite_settings import get_setting
from . import enrollment_signing, vault
from .node_token import (
	MAX_TOKEN_AGE,
	generate_enrollment_token_v2,
	verify_enrollment_token_v2,
)
from .time import utcnow

__all__ = [
	"EnrollmentKeyError",
	"get_public_key_info",
	"get_signing_key",
	"issue_token",
	"rotate_signing_key",
	"verify_token",
]

_log = logging.getLogger(__name__)

SIGNING_KEY_SETTING = "enrollment_signing_key_v2"
SIGNING_KID_SETTING = "enrollment_signing_kid_v2"

_lock = threading.Lock()


class EnrollmentKeyError(RuntimeError):
	"""The signing key is missing or cannot be read; callers must fail closed."""


def _write(conn: sqlite3.Connection, key: str, value: str, *, replace: bool) -> None:
	# Not set_setting: INSERT OR IGNORE keeps a concurrent first creation from overwriting
	# the winner's key, and the value is already vault-encrypted.
	verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
	conn.execute(f"{verb} INTO settings (key, value, updated_at) VALUES (?, ?, ?)", (key, value, utcnow()))


def _store_new(conn: sqlite3.Connection, secret_key: str, *, replace: bool) -> None:
	key = enrollment_signing.generate_private_key()
	seed = enrollment_signing.private_key_seed(key)
	encrypted = vault.encrypt(enrollment_signing.b64u_encode(seed), secret_key)
	kid = enrollment_signing.key_id(key.public_key())
	with transaction(conn, immediate=True):
		_write(conn, SIGNING_KEY_SETTING, encrypted, replace=replace)
		if replace or get_setting(conn, SIGNING_KID_SETTING) is None:
			_write(conn, SIGNING_KID_SETTING, kid, replace=True)
	_log.info("Enrollment signing key %s (kid=%s)", "rotated" if replace else "generated", kid)


def _load(conn: sqlite3.Connection, secret_key: str) -> Ed25519PrivateKey:
	stored = get_setting(conn, SIGNING_KEY_SETTING)
	if stored is None:
		raise EnrollmentKeyError("Enrollment signing key is missing")
	try:
		seed_b64 = vault.decrypt(stored, secret_key)
		return enrollment_signing.private_key_from_seed(enrollment_signing.b64u_decode(seed_b64))
	except ValueError as exc:
		_log.error("Enrollment signing key is unreadable (restored under a different WIREBUDDY_SECRET_KEY?); rotate it")
		raise EnrollmentKeyError("Enrollment signing key is unreadable; rotate it") from exc


def get_signing_key(conn: sqlite3.Connection, secret_key: str) -> Ed25519PrivateKey:
	"""Return the master signing key, creating it on first use.

	An unreadable stored key is never regenerated silently (that would hide a
	restore under the wrong secret); it raises ``EnrollmentKeyError``.
	"""
	if not secret_key:
		raise EnrollmentKeyError("WIREBUDDY_SECRET_KEY is required")
	with _lock:
		if get_setting(conn, SIGNING_KEY_SETTING) is None:
			_store_new(conn, secret_key, replace=False)  # INSERT OR IGNORE: safe across processes
		return _load(conn, secret_key)


def rotate_signing_key(conn: sqlite3.Connection, secret_key: str) -> Ed25519PrivateKey:
	"""Replace the signing key; all unused tokens become invalid."""
	if not secret_key:
		raise EnrollmentKeyError("WIREBUDDY_SECRET_KEY is required")
	with _lock:
		_store_new(conn, secret_key, replace=True)
		return _load(conn, secret_key)


def get_public_key_info(conn: sqlite3.Connection, secret_key: str) -> dict[str, str]:
	"""Return ``{"verify_key": "wbpk2:...", "kid": ...}`` for display; contains no secret."""
	public = get_signing_key(conn, secret_key).public_key()
	return {"verify_key": enrollment_signing.encode_public_key(public), "kid": enrollment_signing.key_id(public)}


def issue_token(
	conn: sqlite3.Connection,
	secret_key: str,
	*,
	master_url: str,
	node_id: str,
	node_name: str,
) -> tuple[str, str]:
	"""Issue ``(token, api_secret)``."""
	return generate_enrollment_token_v2(master_url, node_id, node_name, get_signing_key(conn, secret_key))


def verify_token(
	conn: sqlite3.Connection,
	token_string: str,
	secret_key: str,
	*,
	max_age: timedelta | None = MAX_TOKEN_AGE,
) -> dict[str, str]:
	"""Verify a token and return its payload.

	Raises ValueError for a rejected token and ``EnrollmentKeyError`` when the
	server-side key is unusable. Never creates the signing key.
	"""
	# Format first, so an unsupported token gets its own error even without a key.
	enrollment_signing.decode_token_v2(token_string)
	if not secret_key:
		raise EnrollmentKeyError("WIREBUDDY_SECRET_KEY is required")
	# Verify path is read-only: an anonymous request must not create the key.
	if get_setting(conn, SIGNING_KEY_SETTING) is None:
		raise ValueError("Invalid enrollment token")
	return verify_enrollment_token_v2(token_string, _load(conn, secret_key).public_key(), max_age)
