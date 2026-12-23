#!/usr/bin/env python3
#
# app/utils/passkeys.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WebAuthn ceremony glue on ``gillbates-auth-toolkit``.

The toolkit builds options and verifies responses; this module keeps what the toolkit leaves
to the application: the SQLite-backed one-time challenge store, the per-user passkey limit,
the user-handle key and the option shape the bundled JavaScript reads.

Security requirement:
`passkey_challenges.challenge` MUST remain UNIQUE.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from gillbates_auth_toolkit import (
	RelyingParty,
	derive_user_handle,
)
from gillbates_auth_toolkit.passkeys import begin_authentication, begin_registration

from .key_domains import derive_passkey_user_handle_key

_log = logging.getLogger(__name__)

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

MAX_PASSKEYS_PER_USER = 20


class InvalidChallengeError(Exception):
	"""Raised when a challenge is invalid, expired, or already consumed."""


@dataclass
class AuthenticationChallengeResult:
	"""Result of consuming an authentication challenge."""

	user_id: int | None  # None = usernameless/discoverable flow


def passkey_user_handle(secret_key: str, user_id: int) -> bytes:
	"""Return the opaque WebAuthn ``user.id`` of a user (32 bytes, no personal data)."""
	return derive_user_handle(derive_passkey_user_handle_key(secret_key), user_id)


def client_options(options: dict[str, Any]) -> dict[str, Any]:
	"""Return toolkit options with snake_case keys, the shape the bundled JavaScript reads.

	The browser-facing wire format of the routes predates the toolkit and is kept as it was.
	"""

	def convert(value: Any) -> Any:
		if isinstance(value, dict):
			return {_CAMEL_BOUNDARY.sub("_", str(key)).lower(): convert(item) for key, item in value.items()}
		if isinstance(value, list):
			return [convert(item) for item in value]
		return value

	return convert(options)


def store_registration_challenge(conn: sqlite3.Connection, challenge: str, user_id: int, username: str) -> None:
	"""Store a registration challenge for later verification (multi-worker safe).

	Raises:
		sqlite3.IntegrityError: If challenge already exists (replay attack)
	"""
	# Deferred import to avoid circular dependency: sqlite_passkeys → passkeys
	from ..db.sqlite_passkeys import store_challenge

	store_challenge(conn, challenge, "registration", user_id, username)
	_log.debug("Stored registration challenge for user_id=%d", user_id)


def consume_registration_challenge(conn: sqlite3.Connection, challenge: str) -> tuple[int, str]:
	"""Consume and return (user_id, username) if the challenge is valid.

	Raises:
		InvalidChallengeError: If challenge is invalid, expired, or already consumed
	"""
	from ..db.sqlite_passkeys import consume_challenge

	try:
		user_id, username = consume_challenge(conn, challenge, "registration")
	except KeyError:
		_log.warning("Registration challenge invalid")
		raise InvalidChallengeError("Unknown or already-consumed challenge") from None
	except ValueError as e:
		_log.error("Challenge ceremony type mismatch: %s", e)
		raise InvalidChallengeError(str(e)) from None

	if user_id is None or username is None:
		_log.error("Registration challenge missing user_id or username")
		raise InvalidChallengeError("Invalid challenge data")

	_log.info("Registration challenge consumed")
	return (user_id, username)


def store_authentication_challenge(conn: sqlite3.Connection, challenge: str, user_id: int | None = None) -> None:
	"""Store an authentication challenge; ``user_id`` None is the usernameless flow."""
	from ..db.sqlite_passkeys import store_challenge

	store_challenge(conn, challenge, "authentication", user_id, None)
	_log.debug("Stored authentication challenge for user_id=%s", user_id)


def consume_authentication_challenge(conn: sqlite3.Connection, challenge: str) -> AuthenticationChallengeResult:
	"""Consume and return the challenge result if valid.

	Raises:
		InvalidChallengeError: If challenge is invalid, expired, or already consumed
	"""
	from ..db.sqlite_passkeys import consume_challenge

	try:
		user_id, _ = consume_challenge(conn, challenge, "authentication")
	except KeyError:
		_log.warning("Authentication challenge invalid")
		raise InvalidChallengeError("Unknown or already-consumed challenge") from None
	except ValueError as e:
		_log.error("Challenge ceremony type mismatch: %s", e)
		raise InvalidChallengeError(str(e)) from None

	_log.info("Authentication challenge consumed")
	return AuthenticationChallengeResult(user_id=user_id)


def get_registration_options(
	conn: sqlite3.Connection,
	relying_party: RelyingParty,
	secret_key: str,
	user_id: int,
	username: str,
	existing_credential_ids: list[str],
) -> dict[str, Any]:
	"""Create registration options and store their challenge.

	Raises:
		PasskeyLimitError: The user already holds ``MAX_PASSKEYS_PER_USER`` passkeys.
		PasskeyConfigurationError: A stored credential ID or the user name is unusable.
	"""
	ceremony = begin_registration(
		relying_party,
		user_handle=passkey_user_handle(secret_key, user_id),
		user_name=username,
		existing_credentials=existing_credential_ids,
		max_credentials=MAX_PASSKEYS_PER_USER,
	)
	store_registration_challenge(conn, ceremony.challenge, user_id, username)
	return client_options(ceremony.options)


def get_authentication_options(
	conn: sqlite3.Connection,
	relying_party: RelyingParty,
	user_id: int | None = None,
) -> dict[str, Any]:
	"""Create discoverable-credential options and store their challenge."""
	ceremony = begin_authentication(relying_party)
	store_authentication_challenge(conn, ceremony.challenge, user_id)
	return client_options(ceremony.options)
