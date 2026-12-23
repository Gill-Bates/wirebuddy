#!/usr/bin/env python3
#
# tests/test_passkeys_compat.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Passkeys registered before the move to auth-toolkit keep working, also after a restore.

``tests/fixtures/passkey_pre_toolkit.json`` (``FIXTURE``) was produced by the pre-toolkit ``app/utils/passkeys.py`` (commit 5c7e1a3) with a
software authenticator: its registration result and ``serialize_transports`` output form the
stored row, and the old ``verify_authentication`` accepted ``a5`` (count 5) against it and
rejected ``a2`` (count 2). The tests replay these values through the current code.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException, Response
from gillbates_auth_toolkit import (
	PasskeyVerificationError,
	RelyingParty,
	parse_transports,
)
from gillbates_auth_toolkit.passkeys import verify_authentication, verify_registration
from starlette.requests import Request

from app.api import auth, backup, passkeys
from app.api.passkeys import PasskeyLoginFinishRequest, _serialize_passkey_row
from app.db import sqlite_runtime as rt
from app.db.sqlite_auth import create_auth_token
from app.db.sqlite_passkeys import (
	create_passkey,
	get_passkey_by_credential_id,
	get_passkeys_for_user,
	update_passkey_sign_count,
)
from app.db.sqlite_users import create_user, get_user_by_username
from app.utils.config import Config
from app.utils.passkeys import (
	InvalidChallengeError,
	client_options,
	consume_authentication_challenge,
	get_authentication_options,
	get_registration_options,
	passkey_user_handle,
	store_authentication_challenge,
	store_registration_challenge,
)
from app.utils.socket_peer import SOCKET_PEER_SCOPE_KEY
from app.utils.time import utcnow

SECRET_KEY = "k" * 48
RP = RelyingParty.from_origin("https://vpn.example.com", name="WireBuddy")

FIXTURE = json.loads(Path(__file__).with_name("fixtures").joinpath("passkey_pre_toolkit.json").read_text(encoding="utf-8"))
ROW = FIXTURE["row"]


def _store_old_row(conn: sqlite3.Connection, username: str = "alice") -> int:
	user_id = create_user(conn, username, "Correct-Horse-Battery-9", is_admin=False)
	conn.execute("UPDATE users SET passkey_enabled = 1 WHERE id = ?", (user_id,))
	conn.commit()
	create_passkey(
		conn,
		user_id,
		ROW["credential_id"],
		bytes.fromhex(ROW["public_key"]),
		ROW["sign_count"],
		device_name="YubiKey",
		transports=ROW["transports"],
	)
	return user_id


def test_old_stored_row_verifies_and_the_counter_advances(conn):
	_store_old_row(conn)
	row = get_passkey_by_credential_id(conn, ROW["credential_id"])
	result = verify_authentication(
		RP,
		FIXTURE["a5"],
		expected_challenge=FIXTURE["auth_chal"],
		public_key=bytes(row["public_key"]),
		sign_count=row["sign_count"],
	)
	assert (result.credential_id, result.new_sign_count) == (ROW["credential_id"], 5)
	# The assertion carries the old HMAC user handle; it is neither compared nor an obstacle.
	assert result.user_handle != passkey_user_handle(SECRET_KEY, row["user_id"])
	update_passkey_sign_count(conn, row["id"], result.new_sign_count)
	with pytest.raises(PasskeyVerificationError):
		verify_authentication(
			RP,
			FIXTURE["a5"],
			expected_challenge=FIXTURE["auth_chal"],
			public_key=bytes(row["public_key"]),
			sign_count=5,
		)


def test_counter_regression_against_an_old_row_is_rejected(conn):
	_store_old_row(conn)
	row = get_passkey_by_credential_id(conn, ROW["credential_id"])
	with pytest.raises(PasskeyVerificationError):
		verify_authentication(
			RP,
			FIXTURE["a2"],
			expected_challenge=FIXTURE["auth_chal"],
			public_key=bytes(row["public_key"]),
			sign_count=row["sign_count"],
		)


def test_old_transports_text_is_read_and_new_registrations_store_the_same_values(conn):
	assert ROW["transports"] == '["usb", "nfc"]'
	assert parse_transports(ROW["transports"]) == ("usb", "nfc")
	user_id = _store_old_row(conn)
	assert _serialize_passkey_row(get_passkeys_for_user(conn, user_id)[0])["transports"] == ["usb", "nfc"]
	registered = verify_registration(RP, FIXTURE["reg"], expected_challenge=FIXTURE["reg_chal"])
	assert registered.credential_id == ROW["credential_id"]
	assert registered.public_key.hex() == ROW["public_key"]
	assert registered.transports == ("usb", "nfc")


def test_old_row_survives_backup_restore_and_logs_in_through_the_route(tmp_path: Path, monkeypatch):
	src = tmp_path / "src.db"
	rt._ensure_sqlite_adapters()
	src_conn = sqlite3.connect(str(src), detect_types=sqlite3.PARSE_DECLTYPES)
	src_conn.row_factory = sqlite3.Row
	try:
		from app.db.sqlite_schema import init_schema

		init_schema(src_conn)
		_store_old_row(src_conn)
	finally:
		src_conn.close()
	schema_sql = backup._export_sqlite_schema(src)
	data_sql = backup._export_sqlite_data(src)
	data_dir = tmp_path / "fresh-data"
	data_dir.mkdir()
	live = data_dir / "wirebuddy.db"
	extracted = tmp_path / "extracted" / "data"
	extracted.mkdir(parents=True)
	backup._apply_restored_backup(data_dir, live, extracted, schema_sql, data_sql)

	restored = sqlite3.connect(str(live), detect_types=sqlite3.PARSE_DECLTYPES)
	restored.row_factory = sqlite3.Row
	try:
		stored = get_passkey_by_credential_id(restored, ROW["credential_id"])
		assert (bytes(stored["public_key"]).hex(), stored["sign_count"], stored["transports"]) == (
			ROW["public_key"],
			ROW["sign_count"],
			ROW["transports"],
		)
		monkeypatch.setattr(passkeys, "_get_client_ip", lambda request: "198.51.100.7")
		monkeypatch.setattr(passkeys, "_get_relying_party", lambda request: RP)
		monkeypatch.setattr(auth, "_is_https", lambda request: True)
		store_authentication_challenge(restored, FIXTURE["auth_chal"], None)
		request = Request({"type": "http", "method": "POST", "path": "/api/passkeys/login/finish", "headers": []})
		response = Response()
		passkeys.passkey_login_finish(request, response, PasskeyLoginFinishRequest(credential=FIXTURE["a5"]), restored)
		assert restored.execute("SELECT sign_count FROM passkeys").fetchone()[0] == 5
		assert restored.execute("SELECT COUNT(*) FROM auth_tokens").fetchone()[0] == 1
		assert "auth_token=" in response.headers["set-cookie"]
		# The challenge is consumed by the login: a replay finds nothing.
		with pytest.raises(InvalidChallengeError):
			consume_authentication_challenge(restored, FIXTURE["auth_chal"])
	finally:
		restored.close()


def test_registration_route_stores_the_same_row_format_as_before(conn, monkeypatch):
	user_id = create_user(conn, "dave", "Correct-Horse-Battery-9", is_admin=False)
	monkeypatch.setattr(passkeys, "_get_relying_party", lambda request: RP)
	store_registration_challenge(conn, FIXTURE["reg_chal"], user_id, "dave")
	request = Request({"type": "http", "method": "POST", "path": "/api/passkeys/register/finish", "headers": []})
	body = passkeys.PasskeyRegisterFinishRequest(credential=FIXTURE["reg"], device_name="YubiKey")
	token = "s" * 43
	create_auth_token(conn, user_id, token, utcnow() + timedelta(hours=1), utcnow() + timedelta(hours=8))
	passkeys.passkey_register_finish(request, body, get_user_by_username(conn, "dave"), conn, token)
	stored = get_passkeys_for_user(conn, user_id)[0]
	assert (stored["credential_id"], bytes(stored["public_key"]).hex(), stored["sign_count"]) == (ROW["credential_id"], ROW["public_key"], 0)
	assert parse_transports(stored["transports"]) == parse_transports(ROW["transports"])
	assert get_user_by_username(conn, "dave")["passkey_enabled"]


def test_login_with_a_stale_counter_is_rejected_by_the_route(conn, monkeypatch):
	_store_old_row(conn)
	monkeypatch.setattr(passkeys, "_get_client_ip", lambda request: "198.51.100.8")
	monkeypatch.setattr(passkeys, "_get_relying_party", lambda request: RP)
	store_authentication_challenge(conn, FIXTURE["auth_chal"], None)
	request = Request({"type": "http", "method": "POST", "path": "/api/passkeys/login/finish", "headers": []})
	with pytest.raises(HTTPException) as excinfo:
		passkeys.passkey_login_finish(request, Response(), PasskeyLoginFinishRequest(credential=FIXTURE["a2"]), conn)
	assert excinfo.value.status_code == 401
	assert conn.execute("SELECT sign_count FROM passkeys").fetchone()[0] == ROW["sign_count"]


def test_options_keep_the_snake_case_shape_the_bundled_javascript_reads(conn):
	user_id = create_user(conn, "bob", "Correct-Horse-Battery-9", is_admin=False)
	reg = get_registration_options(conn, RP, SECRET_KEY, user_id, "bob", [ROW["credential_id"]])
	assert {"rp", "user", "challenge", "pub_key_cred_params", "exclude_credentials", "authenticator_selection"} <= set(reg)
	assert reg["user"]["display_name"] == "bob" and reg["exclude_credentials"][0]["id"] == ROW["credential_id"]
	assert {"resident_key", "user_verification"} <= set(reg["authenticator_selection"])
	login = get_authentication_options(conn, RP, None)
	assert login["rp_id"] == "vpn.example.com" and login["user_verification"] == "preferred"
	assert not login.get("allow_credentials")
	assert client_options({"aB": [{"cDe": 1}], "x": "keepValue"}) == {"a_b": [{"c_de": 1}], "x": "keepValue"}


def test_user_handle_is_stable_opaque_and_per_user():
	first = passkey_user_handle(SECRET_KEY, 7)
	assert len(first) == 32 and first == passkey_user_handle(SECRET_KEY, 7)
	assert first != passkey_user_handle(SECRET_KEY, 8) and first != passkey_user_handle("z" * 48, 7)


@pytest.mark.parametrize(
	("rp_id", "origin"),
	[("127.0.0.1", "http://127.0.0.1:8000"), ("example.org", "https://vpn.example.com"), ("vpn.example.com", "http://vpn.example.com")],
)
def test_unusable_relying_party_fails_closed(monkeypatch, rp_id, origin):
	monkeypatch.setattr(passkeys, "_get_rp_id", lambda request: rp_id)
	monkeypatch.setattr(passkeys, "_get_origin", lambda request: origin)
	with pytest.raises(HTTPException) as excinfo:
		passkeys._get_relying_party(Request({"type": "http", "method": "GET", "path": "/", "headers": []}))
	assert excinfo.value.status_code == 500


def _passkey_request(scheme: str, host: str) -> Request:
	return Request(
		{
			"type": "http",
			"method": "POST",
			"path": "/",
			"scheme": scheme,
			"headers": [(b"host", host.encode())],
			"query_string": b"",
			SOCKET_PEER_SCOPE_KEY: "203.0.113.5",
		}
	)


def _unconfigured(monkeypatch, public_origin: str = "") -> None:
	monkeypatch.delenv("PASSKEY_RP_ID", raising=False)
	cfg = Config(Path(), Path(), Path(), Path(), Path(), public_origin=public_origin)
	monkeypatch.setattr(passkeys, "get_config", lambda: cfg)
	monkeypatch.setattr("app.utils.config.get_config", lambda: cfg)


@pytest.mark.parametrize(
	("scheme", "host", "rp_id", "origin"),
	[
		("https", "VPN.example.com:443", "vpn.example.com", "https://vpn.example.com"),
		("https", "vpn.example.com:8443", "vpn.example.com", "https://vpn.example.com:8443"),
		("http", "localhost:8000", "localhost", "http://localhost:8000"),
	],
)
def test_unconfigured_relying_party_follows_the_request(monkeypatch, scheme, host, rp_id, origin):
	_unconfigured(monkeypatch)
	party = passkeys._get_relying_party(_passkey_request(scheme, host))
	assert (party.rp_id, party.origin) == (rp_id, origin)


def test_plain_http_off_loopback_is_refused_and_configuration_wins(monkeypatch):
	_unconfigured(monkeypatch)
	with pytest.raises(HTTPException) as excinfo:
		passkeys._get_relying_party(_passkey_request("http", "vpn.example.com"))
	assert excinfo.value.status_code == 400

	_unconfigured(monkeypatch, "https://configured.example.com")
	party = passkeys._get_relying_party(_passkey_request("http", "vpn.example.com"))
	assert (party.rp_id, party.origin) == ("configured.example.com", "https://configured.example.com")
