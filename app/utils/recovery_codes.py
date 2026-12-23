#!/usr/bin/env python3
#
# app/utils/recovery_codes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Recovery-code issue and verification on ``gillbates-auth-toolkit``.

Codes exist only as the envelope ``{"format": "keyed-v1", "codes": [...]}`` with keyed
digests. Any other stored value, such as the bare unkeyed SHA-256 list of earlier
versions, never matches and is left untouched until the user issues a new set.
"""

from __future__ import annotations

import json

import gillbates_auth_toolkit as auth_toolkit

from .key_domains import derive_recovery_code_key

__all__ = [
	"RECOVERY_FORMAT",
	"has_unkeyed_set",
	"issue_recovery_codes",
	"use_recovery_code",
]
RECOVERY_FORMAT = "keyed-v1"


def issue_recovery_codes(secret_key: str) -> tuple[list[str], str]:
	"""Generate a fresh set; returns ``(plaintext_codes, stored_value)``."""
	codes = auth_toolkit.generate_recovery_codes()
	digests = json.loads(auth_toolkit.hash_recovery_codes(codes, key=derive_recovery_code_key(secret_key)))
	return codes, json.dumps({"format": RECOVERY_FORMAT, "codes": digests})


def _loads(stored: str | None) -> object:
	if not stored:
		return None
	try:
		return json.loads(stored)
	except json.JSONDecodeError, TypeError:
		return None


def _keyed_digests(stored: str | None) -> str | None:
	"""Return the toolkit list for a keyed envelope, or None for any other value."""
	loaded = _loads(stored)
	if not isinstance(loaded, dict) or loaded.get("format") != RECOVERY_FORMAT or not isinstance(loaded.get("codes"), list):
		return None
	return json.dumps(loaded["codes"])


def has_unkeyed_set(stored: str | None) -> bool:
	"""Return True when the stored value is a non-empty bare JSON list (pre-toolkit set)."""
	loaded = _loads(stored)
	return isinstance(loaded, list) and bool(loaded)


def use_recovery_code(candidate: str, stored: str | None, secret_key: str) -> tuple[bool, str | None]:
	"""Verify and consume one code; returns ``(matched, stored_after)``.

	``stored_after`` equals ``stored`` when nothing matched.
	"""
	key = derive_recovery_code_key(secret_key)
	keyed = _keyed_digests(stored)
	if keyed is None:
		# Same hashing work as a wrong code, so an unusable set is not distinguishable by timing.
		auth_toolkit.consume_recovery_code(candidate, "[]", key=key)
		return (False, stored)
	matched, remaining = auth_toolkit.consume_recovery_code(candidate, keyed, key=key)
	if not matched:
		return (False, stored)
	return (True, json.dumps({"format": RECOVERY_FORMAT, "codes": json.loads(remaining)}))
