#!/usr/bin/env python3
#
# tests/test_auth_session_hardening.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Regression tests: mandatory password change gate, cookie auth paths, TOTP replay."""

from __future__ import annotations

import sqlite3
import time
from datetime import timedelta

import gillbates_auth_toolkit as auth_toolkit
import pytest
from fastapi import HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

from app.api import auth as auth_api
from app.api import users as users_api
from app.api.frontend_shared import RedirectTo, require_user_or_redirect
from app.db import sqlite_runtime as rt
from app.db.sqlite_auth import create_auth_token
from app.db.sqlite_schema import init_schema
from app.db.sqlite_users import (
	confirm_user_otp,
	consume_otp_step,
	create_user,
	disable_user_otp,
	get_user_by_id,
	set_user_otp_secret,
)
from app.models.users import LoginRequest, MFAVerifyRequest, RequiredPasswordChangeRequest
from app.utils.config import get_config
from app.utils.recovery_codes import issue_recovery_codes
from app.utils.socket_peer import SOCKET_PEER_SCOPE_KEY
from app.utils.time import utcnow


def _request(path: str, cookie: str | None = None) -> Request:
	headers = [(b"cookie", f"auth_token={cookie}".encode())] if cookie else []
	return Request({"type": "http", "method": "GET", "path": path, "headers": headers, "query_string": b""})


def _add_user(conn: sqlite3.Connection, user_id: int, *, must_change: bool) -> str:
	conn.execute(
		"INSERT INTO users (id, username, password_hash, is_active, must_change_password, created_at) VALUES (?, ?, 'x', 1, ?, ?)",
		(user_id, f"user{user_id}", int(must_change), utcnow()),
	)
	conn.commit()
	token = f"token-{user_id}-{'x' * 32}"
	now = utcnow()
	create_auth_token(conn, user_id, token, now + timedelta(hours=1), now + timedelta(hours=8))
	return token


def _bearer(token: str) -> HTTPAuthorizationCredentials:
	return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)


def test_pending_password_change_blocks_protected_api(conn):
	token = _add_user(conn, 1, must_change=True)
	with pytest.raises(HTTPException) as exc:
		auth_api.get_current_user(_request("/api/wireguard/interfaces"), _bearer(token), conn)
	assert exc.value.status_code == 428
	with pytest.raises(HTTPException) as exc:
		auth_api.get_current_user(_request("/api/me"), _bearer(token), conn)
	assert exc.value.status_code == 428


@pytest.mark.parametrize("path", ["/api/users/me/complete-required-change", "/api/logout", "/ui/change-password"])
def test_pending_password_change_allows_change_and_logout_paths(conn, path):
	token = _add_user(conn, 1, must_change=True)
	user = auth_api.get_current_user(_request(path), _bearer(token), conn)
	assert user["id"] == 1


def test_pending_password_change_blocks_cookie_session(conn):
	token = _add_user(conn, 1, must_change=True)
	with pytest.raises(HTTPException) as exc:
		auth_api.get_current_user(_request("/api/dns/status", cookie=token), None, conn)
	assert exc.value.status_code == 428


def test_regular_user_is_unaffected(conn):
	token = _add_user(conn, 1, must_change=False)
	user = auth_api.get_current_user(_request("/api/wireguard/interfaces"), _bearer(token), conn)
	assert user["id"] == 1


def test_ui_guard_redirects_to_change_password(conn):
	_add_user(conn, 1, must_change=True)
	user = get_user_by_id(conn, 1)
	with pytest.raises(RedirectTo) as exc:
		require_user_or_redirect(_request("/ui/dashboard"), user)
	assert exc.value.url == "/ui/change-password"
	# The change page itself must stay reachable.
	assert require_user_or_redirect(_request("/ui/change-password"), user)["id"] == 1


def test_ui_guard_passes_regular_user(conn):
	_add_user(conn, 1, must_change=False)
	user = get_user_by_id(conn, 1)
	assert require_user_or_redirect(_request("/ui/dashboard"), user)["id"] == 1


@pytest.mark.parametrize("change", ["password_hash = 'reset'", "is_active = 0"])
def test_no_session_for_an_account_changed_after_the_credential_check(conn, monkeypatch, change):
	_add_user(conn, 1, must_change=False)
	checked = get_user_by_id(conn, 1)
	conn.execute(f"UPDATE users SET {change} WHERE id = 1")
	conn.commit()
	monkeypatch.setattr(auth_api, "_is_https", lambda request: True)
	response = Response()

	with pytest.raises(HTTPException) as exc:
		auth_api._issue_session(conn, _request("/api/login"), response, checked, "198.51.100.7")

	assert exc.value.status_code == 401
	assert "set-cookie" not in response.headers
	assert conn.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0] == 1


def _login_request(path: str) -> Request:
	scope = {"type": "http", "method": "POST", "path": path, "headers": [], "query_string": b"", "client": ("127.0.0.1", 1)}
	return Request({**scope, SOCKET_PEER_SCOPE_KEY: "127.0.0.1"})


@pytest.mark.parametrize("factor", ["totp", "recovery"])
def test_mfa_step_rejects_a_password_changed_after_the_first_step(conn, monkeypatch, totp_code, factor):
	monkeypatch.setattr(auth_api, "_is_https", lambda request: True)
	user_id = create_user(conn, "carol", "Correct-Horse-Battery-9", is_admin=False)
	secret = auth_toolkit.generate_secret()
	codes, serialized = issue_recovery_codes(get_config().secret_key)
	assert set_user_otp_secret(conn, user_id, secret)
	assert confirm_user_otp(conn, user_id, serialized)
	login = LoginRequest(username="carol", password="Correct-Horse-Battery-9")
	first = auth_api.login(_login_request("/api/login"), Response(), login, conn)
	mfa_token = first["data"]["mfa_token"]
	conn.execute("UPDATE users SET password_hash = 'reset' WHERE id = ?", (user_id,))
	conn.commit()
	code = totp_code(secret) if factor == "totp" else codes[0]
	response = Response()

	with pytest.raises(HTTPException) as exc:
		payload = MFAVerifyRequest(username="carol", mfa_token=mfa_token, code=code)
		auth_api.verify_mfa(_login_request("/api/mfa/verify"), response, payload, conn)

	assert exc.value.status_code == 401
	assert "set-cookie" not in response.headers
	user = get_user_by_id(conn, user_id)
	assert (user["otp_last_used_step"], user["otp_recovery_codes"]) == (None, serialized)
	assert conn.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0] == 0


def test_password_login_issues_no_session_when_otp_is_enabled_meanwhile(conn, monkeypatch):
	monkeypatch.setattr(auth_api, "_is_https", lambda request: True)
	create_user(conn, "carol", "Correct-Horse-Battery-9", is_admin=False)

	def enable_otp_while_hashing(password, password_hash):
		conn.execute("UPDATE users SET otp_enabled = 1 WHERE username = 'carol'")
		conn.commit()
		return True

	monkeypatch.setattr(auth_api, "verify_password", enable_otp_while_hashing)
	with pytest.raises(HTTPException) as exc:
		auth_api.login(_login_request("/api/login"), Response(), LoginRequest(username="carol", password="x" * 12), conn)

	assert exc.value.status_code == 401
	assert conn.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0] == 0


def test_required_password_change_loses_against_a_reset_after_authentication(conn):
	token = _add_user(conn, 1, must_change=True)
	request = _request("/api/users/me/complete-required-change")
	current_user = auth_api.get_current_user(request, _bearer(token), conn)
	conn.execute("UPDATE users SET password_hash = 'reset' WHERE id = 1")
	conn.commit()

	with pytest.raises(HTTPException) as exc:
		users_api.complete_required_password_change(request, RequiredPasswordChangeRequest(new_password="Attacker-Password-9"), conn, current_user)

	assert exc.value.status_code == 409
	assert get_user_by_id(conn, 1)["password_hash"] == "reset"


@pytest.mark.parametrize("path", ["/", "/login", "/login/", "/ui/dashboard", "/api/me"])
def test_cookie_auth_allowed_paths(path):
	assert auth_api._allow_cookie_auth_for_path(path) is True


@pytest.mark.parametrize("path", ["/loginx", "/login/extra", "/static/app.js", "/health", "/other"])
def test_cookie_auth_rejected_paths(path):
	assert auth_api._allow_cookie_auth_for_path(path) is False


def test_optional_user_detects_session_on_login_page(conn):
	token = _add_user(conn, 1, must_change=False)
	user = auth_api.get_current_user_optional(_request("/login", cookie=token), None, conn)
	assert user is not None and user["id"] == 1


def test_totp_step_matches_current_code_only(totp_code):
	secret = auth_toolkit.generate_secret()
	step = auth_toolkit.verify(secret, totp_code(secret))
	assert step == int(time.time()) // 30
	assert auth_toolkit.verify(secret, "000000" if totp_code(secret) != "000000" else "111111") is None
	assert auth_toolkit.verify(secret, "abc") is None


@pytest.mark.parametrize("stored_secret", ["GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "gezdgnbvgy3tqojqgezdgnbvgy3tqojq"])
def test_totp_accepts_previously_stored_secret_forms_with_rfc6238_vector(stored_secret):
	# RFC 6238 appendix B: at T=59 the 6-digit SHA-1 code is 287082 (counter 1); a stored secret
	# written by the former implementation (either case) must keep verifying.
	assert auth_toolkit.verify(stored_secret, "287082", now=59) == 1
	assert auth_toolkit.verify(stored_secret, "287082", now=89) is None
	assert auth_toolkit.verify(stored_secret, "287082", now=29) is None


def test_totp_matches_independent_reference_and_rejects_codes_of_other_steps(totp_code):
	secret = auth_toolkit.generate_secret()
	assert len(secret) == 32 and secret == secret.upper()
	now = 1_700_000_000
	assert auth_toolkit.verify(secret, totp_code(secret, now), now=now) == now // 30
	assert auth_toolkit.verify(secret, totp_code(secret, now - 30), now=now) is None
	assert auth_toolkit.verify(secret, totp_code(secret, now + 30), now=now) is None


def test_consume_otp_step_rejects_replay_and_older_steps(conn):
	_add_user(conn, 1, must_change=False)
	assert consume_otp_step(conn, 1, 100) is True
	assert consume_otp_step(conn, 1, 100) is False
	assert consume_otp_step(conn, 1, 99) is False
	assert consume_otp_step(conn, 1, 101) is True


def test_otp_step_is_reset_on_new_secret_and_disable(conn):
	_add_user(conn, 1, must_change=False)
	assert consume_otp_step(conn, 1, 500) is True
	assert set_user_otp_secret(conn, 1, auth_toolkit.generate_secret())
	assert consume_otp_step(conn, 1, 500) is True
	assert disable_user_otp(conn, 1)
	assert consume_otp_step(conn, 1, 500) is True


def test_migration_adds_otp_last_used_step_to_existing_database():
	rt._ensure_sqlite_adapters()
	old = sqlite3.connect(":memory:", detect_types=sqlite3.PARSE_DECLTYPES)
	old.row_factory = sqlite3.Row
	try:
		init_schema(old)
		old.execute("ALTER TABLE users DROP COLUMN otp_last_used_step")
		old.commit()
		init_schema(old)
		cols = {row["name"] for row in old.execute("PRAGMA table_info(users)")}
		assert "otp_last_used_step" in cols
	finally:
		old.close()


def test_confirm_otp_second_confirm_with_stale_row_is_rejected(conn):
	token = _add_user(conn, 1, must_change=False)
	assert set_user_otp_secret(conn, 1, auth_toolkit.generate_secret())
	assert confirm_user_otp(conn, 1, "codes-first") is True

	# A parallel confirm that already passed the pending check must lose cleanly.
	assert confirm_user_otp(conn, 1, "codes-second") is False
	assert get_user_by_id(conn, 1)["otp_recovery_codes"] == "codes-first"
	assert conn.execute("SELECT COUNT(*) FROM auth_tokens WHERE user_id = 1").fetchone()[0] == 1
	assert token


def test_confirm_endpoint_with_stale_user_row_returns_409_and_keeps_state(conn, monkeypatch, totp_code):
	token = _add_user(conn, 1, must_change=False)
	secret = auth_toolkit.generate_secret()
	assert set_user_otp_secret(conn, 1, secret)
	stale_user = get_user_by_id(conn, 1)
	monkeypatch.setattr(auth_api, "decrypt_otp_secret", lambda _value: secret)
	# The winning request already enabled OTP after this request loaded its row.
	assert confirm_user_otp(conn, 1, "codes-first") is True

	request = Request(
		{
			"type": "http",
			"method": "POST",
			"path": "/api/auth/me/otp/confirm",
			"headers": [],
			"query_string": b"",
			"client": ("127.0.0.1", 1),
			SOCKET_PEER_SCOPE_KEY: "127.0.0.1",
		}
	)
	payload = auth_api.OTPConfirmRequest(code=totp_code(secret))
	with pytest.raises(HTTPException) as exc:
		auth_api.confirm_my_otp_setup(request, Response(), payload, conn, stale_user)

	assert exc.value.status_code == 409
	assert get_user_by_id(conn, 1)["otp_recovery_codes"] == "codes-first"
	assert conn.execute("SELECT COUNT(*) FROM auth_tokens WHERE user_id = 1").fetchone()[0] == 1
	assert token


def test_otp_setup_info_rejects_a_non_base32_stored_secret(monkeypatch):
	monkeypatch.setattr(auth_api, "_require_otp_setup_pending", lambda user: "not base32 !!")
	with pytest.raises(HTTPException) as excinfo:
		auth_api.get_otp_setup_info({"id": 7, "username": "alice"})
	assert excinfo.value.status_code == 409
