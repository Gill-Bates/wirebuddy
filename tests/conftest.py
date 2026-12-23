#!/usr/bin/env python3
#
# tests/conftest.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Shared fixtures for the backend test suite."""

from __future__ import annotations

import base64
import hashlib
import hmac
import sqlite3
import time

import pytest

from app.db import sqlite_runtime as rt
from app.db.sqlite_schema import init_schema


def _open_schema_db(*, check_same_thread: bool) -> sqlite3.Connection:
	rt._ensure_sqlite_adapters()
	connection = sqlite3.connect(":memory:", detect_types=sqlite3.PARSE_DECLTYPES, check_same_thread=check_same_thread)
	connection.row_factory = sqlite3.Row
	init_schema(connection)
	return connection


@pytest.fixture()
def conn():
	"""A fresh in-memory database with the full application schema."""
	connection = _open_schema_db(check_same_thread=True)
	try:
		yield connection
	finally:
		connection.close()


@pytest.fixture()
def threadsafe_conn():
	"""Like ``conn`` but usable across threadpool hops, as production connections are.

	Handlers that offload SQLite work via ``asyncio.to_thread``/``run_in_threadpool``
	need ``check_same_thread=False``; the plain ``conn`` is single-thread only.
	"""
	connection = _open_schema_db(check_same_thread=False)
	try:
		yield connection
	finally:
		connection.close()


def _rfc6238_code(secret: str, at: float | None = None) -> str:
	"""Independent RFC 6238 reference (SHA-1, 30 s, 6 digits) used as the oracle for TOTP tests."""
	key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
	counter = int(time.time() if at is None else at) // 30
	digest = hmac.digest(key, counter.to_bytes(8, "big"), hashlib.sha1)
	offset = digest[-1] & 0x0F
	return str((int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF) % 10**6).zfill(6)


@pytest.fixture()
def totp_code():
	"""Callable ``(secret, at=None) -> current 6-digit code`` from the reference implementation."""
	return _rfc6238_code
