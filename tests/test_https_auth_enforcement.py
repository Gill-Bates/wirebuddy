#!/usr/bin/env python3
#
# tests/test_https_auth_enforcement.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""HTTPS enforcement for authentication transport (P2.1).

The opt-in WIREBUDDY_REQUIRE_HTTPS_AUTH flag upgrades the plaintext-auth
warning to a hard rejection, with a single implicit exception for loopback
peers so local HTTP development keeps working. Default behaviour (flag off,
GUI HTTPS off) stays a warning so documented plain-HTTP LAN installs still log
in.
"""

from __future__ import annotations

import secrets
import sqlite3
import uuid
from datetime import timedelta

import pytest
from fastapi import HTTPException, Request

from app.api import auth as auth_api
from app.db.sqlite_auth import create_auth_token
from app.db.sqlite_runtime import close_connection, connect
from app.db.sqlite_schema import init_schema
from app.db.sqlite_users import create_user
from app.utils import config as config_mod
from app.utils import rate_limit
from app.utils.socket_peer import SOCKET_PEER_SCOPE_KEY, wrap_with_proxy_headers
from app.utils.time import utcnow


class _FakeConfig:
	def __init__(self, require_https_auth: bool) -> None:
		self.require_https_auth = require_https_auth
		self.force_https = False
		# Default trusted proxies: loopback only.
		self._trusted = ("127.0.0.0/8", "::1/128")

	def is_trusted_proxy_ip(self, ip_text: str) -> bool:
		import ipaddress

		try:
			ip_obj = ipaddress.ip_address(ip_text)
		except ValueError:
			return False
		return any(ip_obj in ipaddress.ip_network(net) for net in self._trusted)


def _request(scheme: str, client_ip: str, *, forwarded_proto: str | None = None) -> Request:
	headers = []
	if forwarded_proto is not None:
		headers.append((b"x-forwarded-proto", forwarded_proto.encode()))
	return Request(
		{
			"type": "http",
			"method": "POST",
			"path": "/api/auth/login",
			"scheme": scheme,
			"server": ("wirebuddy.example", 443 if scheme == "https" else 80),
			"headers": headers,
			"query_string": b"",
			"client": (client_ip, 12345),
			SOCKET_PEER_SCOPE_KEY: client_ip,
		}
	)


def _use_config(monkeypatch, *, require_https_auth: bool) -> None:
	cfg = _FakeConfig(require_https_auth)
	monkeypatch.setattr(config_mod, "get_config", lambda: cfg)


def test_https_request_is_allowed(conn: sqlite3.Connection, monkeypatch) -> None:
	_use_config(monkeypatch, require_https_auth=True)
	assert auth_api._enforce_https_transport(conn, _request("https", "203.0.113.5"), "test") is True


def test_plain_http_rejected_when_flag_set(conn: sqlite3.Connection, monkeypatch) -> None:
	_use_config(monkeypatch, require_https_auth=True)
	with pytest.raises(HTTPException) as exc:
		auth_api._enforce_https_transport(conn, _request("http", "203.0.113.5"), "test")
	assert exc.value.status_code == 400


def test_loopback_http_allowed_even_with_flag(conn: sqlite3.Connection, monkeypatch) -> None:
	_use_config(monkeypatch, require_https_auth=True)
	# Loopback is the single implicit dev exception; returns False (not secure)
	# but does not raise.
	assert auth_api._enforce_https_transport(conn, _request("http", "127.0.0.1"), "test") is False


def test_plain_http_allowed_with_warning_by_default(conn: sqlite3.Connection, monkeypatch) -> None:
	_use_config(monkeypatch, require_https_auth=False)
	# Flag off, GUI HTTPS off: historical behaviour preserved (warn, allow).
	assert auth_api._enforce_https_transport(conn, _request("http", "203.0.113.5"), "test") is False


@pytest.mark.parametrize(
	("client_ip", "expected"),
	[("127.0.0.1", True), ("::1", True), ("10.0.0.5", False), ("203.0.113.5", False)],
)
def test_is_loopback_peer(client_ip: str, expected: bool) -> None:
	assert auth_api._is_loopback_peer(_request("http", client_ip)) is expected


def test_spoofed_forwarded_proto_from_untrusted_peer_is_ignored(conn: sqlite3.Connection, monkeypatch) -> None:
	_use_config(monkeypatch, require_https_auth=True)
	# A non-trusted-proxy peer claiming https via X-Forwarded-Proto must not
	# bypass the requirement.
	req = _request("http", "203.0.113.5", forwarded_proto="https")
	with pytest.raises(HTTPException):
		auth_api._enforce_https_transport(conn, req, "test")


# ─── node bearer authentication follows the same transport rule ──────────────


def _node_auth(conn: sqlite3.Connection, monkeypatch, request: Request, *, flag: bool, gui_https: bool) -> None:
	from app.api import nodes_sync
	from app.db.sqlite_settings import set_setting

	monkeypatch.setattr(nodes_sync, "get_config", lambda: _FakeConfig(flag))
	monkeypatch.setattr(config_mod, "get_config", lambda: _FakeConfig(flag))
	set_setting(conn, "gui_https_enabled", "1" if gui_https else "0")
	nodes_sync.get_current_node(request, "Bearer unknown-secret", conn)


def test_node_auth_rejects_plain_http_when_gui_https_enabled(conn: sqlite3.Connection, monkeypatch) -> None:
	with pytest.raises(HTTPException) as exc:
		_node_auth(conn, monkeypatch, _request("http", "203.0.113.5"), flag=False, gui_https=True)
	assert exc.value.status_code == 400


def test_node_auth_loopback_http_passes_transport_check(conn: sqlite3.Connection, monkeypatch) -> None:
	# Transport accepted; the unknown secret is then rejected with 401, not 400.
	with pytest.raises(HTTPException) as exc:
		_node_auth(conn, monkeypatch, _request("http", "127.0.0.1"), flag=False, gui_https=True)
	assert exc.value.status_code == 401


def test_node_auth_plain_http_allowed_by_default(conn: sqlite3.Connection, monkeypatch) -> None:
	with pytest.raises(HTTPException) as exc:
		_node_auth(conn, monkeypatch, _request("http", "203.0.113.5"), flag=False, gui_https=False)
	assert exc.value.status_code == 401


def test_forwarded_loopback_behind_trusted_proxy_does_not_bypass_https(threadsafe_conn: sqlite3.Connection, monkeypatch, tmp_path) -> None:
	from starlette.applications import Starlette
	from starlette.responses import JSONResponse
	from starlette.routing import Route
	from starlette.testclient import TestClient

	import app as app_pkg
	from app import server

	monkeypatch.setenv("WIREBUDDY_DATA_DIR", str(tmp_path / "data"))
	monkeypatch.setenv("WIREBUDDY_TRUSTED_PROXIES", "10.0.0.5/32")
	monkeypatch.setenv("WIREBUDDY_REQUIRE_HTTPS_AUTH", "true")
	cfg = config_mod.load_config()
	monkeypatch.setattr(config_mod, "get_config", lambda: cfg)

	async def probe(request: Request) -> JSONResponse:
		# Uvicorn rewrites scope["client"] to the forwarded 127.0.0.1 here.
		assert request.scope["client"][0] == "127.0.0.1"
		try:
			secure = auth_api._enforce_https_transport(threadsafe_conn, request, "test")
		except HTTPException as exc:
			return JSONResponse({"status": exc.status_code})
		return JSONResponse({"status": 200, "secure": secure})

	monkeypatch.setattr(app_pkg, "create_app", lambda: Starlette(routes=[Route("/", probe)]))
	client = TestClient(server.create_served_app(), client=("10.0.0.5", 50000))
	assert client.get("/", headers={"X-Forwarded-For": "127.0.0.1"}).json() == {"status": 400}


@pytest.fixture
def access_api(monkeypatch, tmp_path):
	"""Real app with an admin session; yields a factory for a client on a given base URL."""
	from fastapi.testclient import TestClient

	from app import main

	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", "x" * 48)
	monkeypatch.setenv("WIREBUDDY_DATA_DIR", str(tmp_path))
	for name in ("WIREBUDDY_PUBLIC_ORIGIN", "WIREBUDDY_REQUIRE_HTTPS_AUTH", "WIREBUDDY_ALLOWED_HOSTS"):
		monkeypatch.delenv(name, raising=False)
	bucket = f"test-{uuid.uuid4().hex}"
	monkeypatch.setattr(rate_limit, "rate_limit_key", lambda _request: bucket)
	app = main.create_app()
	served = wrap_with_proxy_headers(app, "127.0.0.1")  # records the socket peer, as app.server does
	token = secrets.token_urlsafe(32)
	db = connect(app.state.db_path)
	try:
		init_schema(db)
		user_id = create_user(db, "access-admin", "correct horse battery", is_admin=True)
		expires = utcnow() + timedelta(hours=1)
		create_auth_token(db, user_id, token, expires, expires)
	finally:
		close_connection(db)

	def client(base_url: str) -> TestClient:
		return TestClient(served, base_url=base_url, client=("127.0.0.1", 50000), headers={"Authorization": f"Bearer {token}", "Origin": base_url})

	return client


@pytest.mark.parametrize(
	("url", "headers", "hint"),
	[
		("https://other.example.com", {}, "You are using https://vpn.example.com."),
		("https://vpn.example.com", {"Origin": "https://evil.example.com"}, "Open WireBuddy under https://vpn.example.com"),
		("https://vpn.example.com", {"Host": "internal:8000"}, "Host header"),
		("vpn.example.com", {}, "Invalid public URL"),
	],
)
def test_public_url_must_match_the_current_request(access_api, url, headers, hint):
	response = access_api("https://vpn.example.com").patch("/api/settings/access", json={"public_origin": url}, headers=headers)
	assert response.status_code == 400, response.text
	assert hint in response.json()["detail"]


def test_public_url_is_saved_pending_a_restart_and_can_be_cleared(access_api):
	client = access_api("https://vpn.example.com")
	data = client.patch("/api/settings/access", json={"public_origin": "https://vpn.example.com/", "require_https_auth": True}).json()["data"]
	assert data["public_origin"]["value"] == "https://vpn.example.com"
	assert data["public_origin"]["active"] is None
	assert data["require_https_auth"]["value"] is True
	assert data["restart_required"] is True
	data = client.patch("/api/settings/access", json={"public_origin": "", "require_https_auth": False}).json()["data"]
	assert data["public_origin"]["value"] is None
	assert data["restart_required"] is False


def test_https_requirement_needs_https_and_environment_locks_it(access_api, monkeypatch):
	client = access_api("http://localhost")
	assert client.patch("/api/settings/access", json={"require_https_auth": True}).status_code == 400
	monkeypatch.setenv("WIREBUDDY_PUBLIC_ORIGIN", "https://env.example.com")
	assert client.patch("/api/settings/access", json={"public_origin": ""}).status_code == 409
	assert client.get("/api/settings/access").json()["data"]["public_origin"]["locked"] is True
