#!/usr/bin/env python3
#
# tests/test_passkey_login_session.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Passkey login must issue its session exactly like the password login.

WebAuthn verification and challenge bookkeeping are stubbed; everything from
the sign-count update onwards runs against a real schema.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from starlette.requests import Request

from app.api import auth, passkeys
from app.api.passkeys import PasskeyLoginFinishRequest
from app.db.sqlite_auth import create_auth_token, delete_user_tokens
from app.db.sqlite_users import create_user
from app.utils.time import utcnow

_CREDENTIAL_ID = "cred-1"


@pytest.fixture()
def passkey_user(conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch) -> int:
	user_id = create_user(conn, "alice", "Correct-Horse-Battery-9", is_admin=False)
	conn.execute("UPDATE users SET passkey_enabled = 1 WHERE id = ?", (user_id,))
	conn.execute(
		"INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, created_at) VALUES (?, ?, ?, 0, ?)",
		(user_id, _CREDENTIAL_ID, b"pk", utcnow()),
	)
	conn.commit()

	monkeypatch.setattr(passkeys, "_get_client_ip", lambda request: "198.51.100.7")
	monkeypatch.setattr(passkeys, "_get_relying_party", lambda request: None)
	monkeypatch.setattr(passkeys, "client_data_challenge", lambda credential: "c")
	monkeypatch.setattr(passkeys, "consume_authentication_challenge", lambda conn, challenge: SimpleNamespace(user_id=None))
	monkeypatch.setattr(passkeys, "verify_authentication", lambda *args, **kwargs: SimpleNamespace(new_sign_count=5))
	return user_id


def _login(conn: sqlite3.Connection) -> Response:
	request = Request({"type": "http", "method": "POST", "path": "/api/passkeys/login/finish", "headers": []})
	response = Response()
	payload = PasskeyLoginFinishRequest(credential={"id": _CREDENTIAL_ID})
	passkeys.passkey_login_finish(request, response, payload, conn)
	return response


def _state(conn: sqlite3.Connection) -> tuple[int, int]:
	tokens = conn.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0]
	sign_count = conn.execute("SELECT sign_count FROM passkeys WHERE credential_id = ?", (_CREDENTIAL_ID,)).fetchone()[0]
	return tokens, sign_count


@pytest.mark.usefixtures("passkey_user")
def test_plaintext_passkey_login_is_rejected_when_https_is_required(conn, monkeypatch):
	monkeypatch.setattr(auth, "_is_https", lambda request: False)
	monkeypatch.setattr(auth, "get_gui_https_enabled", lambda conn: True)

	with pytest.raises(HTTPException) as excinfo:
		_login(conn)

	assert excinfo.value.status_code == 400
	# Rolled back as a unit: no session, and the authenticator counter is untouched.
	assert _state(conn) == (0, 0)


@pytest.mark.usefixtures("passkey_user")
def test_https_passkey_login_sets_the_same_cookie_as_password_login(conn, monkeypatch):
	monkeypatch.setattr(auth, "_is_https", lambda request: True)

	cookie = _login(conn).headers["set-cookie"]

	assert cookie.startswith("auth_token=")
	assert "HttpOnly" in cookie
	assert "Secure" in cookie
	assert "SameSite=lax" in cookie
	assert _state(conn) == (1, 5)


@pytest.mark.usefixtures("passkey_user")
def test_sign_count_regression_is_a_401_without_session(conn, monkeypatch):
	monkeypatch.setattr(auth, "_is_https", lambda request: True)
	conn.execute("UPDATE passkeys SET sign_count = 9 WHERE credential_id = ?", (_CREDENTIAL_ID,))
	conn.commit()
	with pytest.raises(HTTPException) as excinfo:
		_login(conn)
	assert excinfo.value.status_code == 401
	assert _state(conn) == (0, 9)


@pytest.fixture()
def register_env(conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch) -> sqlite3.Row:
	user_id = create_user(conn, "bob", "Correct-Horse-Battery-9", is_admin=False)
	user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
	monkeypatch.setattr(passkeys, "_get_relying_party", lambda request: None)
	monkeypatch.setattr(passkeys, "client_data_challenge", lambda credential: "c")
	monkeypatch.setattr(passkeys, "consume_registration_challenge", lambda conn, challenge: (user_id, "bob"))
	result = SimpleNamespace(credential_id="new-cred", public_key=b"pk", sign_count=0, transports=[])
	monkeypatch.setattr(passkeys, "verify_registration", lambda *args, **kwargs: result)
	return user


def _session(conn: sqlite3.Connection, user_id: int) -> str:
	token = f"session-{user_id}-{'x' * 32}"
	now = utcnow()
	create_auth_token(conn, user_id, token, now + timedelta(hours=1), now + timedelta(hours=8))
	return token


def _register(conn: sqlite3.Connection, user: sqlite3.Row, token: str | None = None) -> None:
	request = Request({"type": "http", "method": "POST", "path": "/api/passkeys/register/finish", "headers": []})
	payload = passkeys.PasskeyRegisterFinishRequest(credential={"id": "new-cred"})
	passkeys.passkey_register_finish(request, payload, user, conn, token or _session(conn, user["id"]))


def test_register_finish_rejects_duplicate_credential_with_409(conn, register_env):
	token = _session(conn, register_env["id"])
	_register(conn, register_env, token)
	with pytest.raises(HTTPException) as excinfo:
		_register(conn, register_env, token)
	assert excinfo.value.status_code == 409
	assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 1


def test_register_finish_rejects_an_account_reset_since_authentication(conn, register_env):
	conn.execute("UPDATE users SET password_hash = 'reset' WHERE id = ?", (register_env["id"],))
	conn.commit()
	with pytest.raises(HTTPException) as excinfo:
		_register(conn, register_env)
	assert excinfo.value.status_code == 401
	assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 0


def test_register_finish_rejects_a_revoked_session(conn, register_env):
	token = _session(conn, register_env["id"])
	delete_user_tokens(conn, register_env["id"])
	with pytest.raises(HTTPException) as excinfo:
		_register(conn, register_env, token)
	assert excinfo.value.status_code == 401
	assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 0


def test_register_finish_enforces_the_passkey_limit(conn, register_env, monkeypatch):
	monkeypatch.setattr(passkeys, "MAX_PASSKEYS_PER_USER", 0)
	with pytest.raises(HTTPException) as excinfo:
		_register(conn, register_env)
	assert excinfo.value.status_code == 400
	assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 0
