#!/usr/bin/env python3
#
# tests/test_server_startup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Tests for the shared start path in ``app.server``.

Covers the two pieces the Docker health check and the HTTPS listener rely on:
the runtime listener state the probe reads, and the validation that keeps the
optional plaintext ACME listener from colliding with the GUI port.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from gillbates_sqlite_toolkit.migrations import UnsupportedRuntimeError

from app.main import _lifespan
from app.server import _record_listener_state, _resolve_acme_http_port


@pytest.mark.parametrize(
	("raw", "gui_port", "expected"),
	[
		("80", 8000, 80),
		(None, 8000, 80),
		("", 8000, 80),
		("0", 8000, 0),
		("8080", 443, 8080),
		("80", 80, 0),
		("65536", 8000, 0),
		("-1", 8000, 0),
		("eighty", 8000, 0),
		("²", 8000, 0),
	],
)
def test_acme_port_is_validated_against_range_and_gui_port(raw, gui_port, expected):
	assert _resolve_acme_http_port(raw, gui_port) == expected


@pytest.mark.parametrize(
	("scheme", "host", "port", "expected"),
	[
		("http", "0.0.0.0", 8000, "SCHEME=http\nHOST=127.0.0.1\nPORT=8000\n"),  # noqa: S104 - wildcard bind under test
		("https", "::", 8443, "SCHEME=https\nHOST=[::1]\nPORT=8443\n"),
		("https", "::1", 8443, "SCHEME=https\nHOST=[::1]\nPORT=8443\n"),
		("http", "192.0.2.10", 80, "SCHEME=http\nHOST=192.0.2.10\nPORT=80\n"),
	],
)
def test_listener_state_records_a_reachable_probe_address(monkeypatch, tmp_path: Path, scheme, host, port, expected):
	state = tmp_path / "run" / "listener.env"
	monkeypatch.setenv("WIREBUDDY_LISTENER_STATE", str(state))

	_record_listener_state(scheme, host, port)

	assert state.read_text(encoding="utf-8") == expected
	assert not state.with_name("listener.env.tmp").exists()


def test_listener_state_is_not_written_outside_docker(monkeypatch, tmp_path: Path):
	monkeypatch.delenv("WIREBUDDY_LISTENER_STATE", raising=False)

	_record_listener_state("https", "0.0.0.0", 8443)  # noqa: S104 - wildcard bind under test

	assert list(tmp_path.iterdir()) == []


def test_acme_challenge_written_to_disk_is_served_by_the_plaintext_listener(tmp_path: Path):
	"""The HTTP-01 path end to end, minus Let's Encrypt.

	Regression: ``_atomic_write_bytes`` called FastAPI's ``Path`` marker instead
	of ``pathlib.Path``, so every ACME write (account key, certificate,
	challenge) raised and certificate issuance could not work.
	"""
	import asyncio

	from app.api.acme import _save_challenge
	from app.utils.acme_http import build_acme_http_app

	token = "abcdefghijklmnopqrstuvwxyz012345"
	_save_challenge(tmp_path, token, f"{token}.keyauth")
	assert (tmp_path / ".challenges.json").stat().st_mode & 0o777 == 0o600

	app = build_acme_http_app(tmp_path, 8443, public_origin="https://wb.example.test:8443")
	sent: list[dict] = []

	async def send(message: dict) -> None:
		sent.append(message)

	asyncio.run(app({"type": "http", "path": f"/.well-known/acme-challenge/{token}"}, None, send))

	assert sent[0]["status"] == 200
	assert sent[1]["body"] == f"{token}.keyauth".encode()


def test_bootstrap_does_not_start_interface_with_failed_regeneration(monkeypatch, tmp_path: Path):
	"""Fail closed: an enabled interface whose config regeneration failed must not be started from a stale file."""
	from types import SimpleNamespace

	from app import main
	from app.api import wireguard_config
	from app.db import sqlite_interfaces
	from app.db.sqlite_runtime import close_connection, connect

	key = "k" * 40
	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", key)
	db_path = tmp_path / "wirebuddy.db"
	conn = connect(db_path)
	main.init_schema(conn)
	for name, port in (("wg0", 51820), ("wg1", 51821)):
		sqlite_interfaces.create_interface(conn, name, "a" * 44, "b" * 44, f"10.{port - 51820 + 10}.0.1/24", listen_port=port)
	close_connection(conn)

	def _fake_regen(config_path, conn, pepper=""):
		return wireguard_config.RegenResult(succeeded=["wg1"], failed={"wg0": "disk full"})

	monkeypatch.setattr(wireguard_config, "regenerate_all_configs", _fake_regen)
	monkeypatch.setattr(main, "_purge_staged_interface_configs", lambda path: None)
	# The bootstrap also probes hard-coded real DB paths (e.g. /opt/wirebuddy/data) for missing settings.
	monkeypatch.setattr(main, "recover_missing_global_settings", lambda *_args, **_kwargs: 0)
	cfg = SimpleNamespace(db_path=db_path, secret_key=key, base_dir=tmp_path)

	interfaces, key_mismatch, _ = main._bootstrap_sync(cfg)

	assert not key_mismatch
	assert interfaces == ["wg1"]


def test_lifespan_signal_sets_shutdown_event_and_keeps_previous_handler(monkeypatch, tmp_path: Path):
	"""SIGTERM must end SSE streams via the shutdown event and still reach uvicorn's handler; exit restores it."""
	import asyncio
	import signal
	from types import SimpleNamespace

	from app import main

	async def _noop(*_args) -> None:
		return None

	async def _gate_bootstrap(ctx) -> None:
		# The first-boot gate skips the operational startup (WireGuard, DNS, scheduler).
		ctx.app.state.bootstrap_gate_active = True

	monkeypatch.setattr(main, "_require_trusted_binaries", lambda: None)
	monkeypatch.setattr(main, "_verify_host_network_mode", _noop)
	monkeypatch.setattr(main, "_acquire_application_lock", lambda _data_dir: None)
	monkeypatch.setattr(main, "_release_application_lock", lambda _fd: None)
	monkeypatch.setattr(main, "_phase_bootstrap", _gate_bootstrap)
	monkeypatch.setattr(main, "_do_shutdown", _noop)
	app = SimpleNamespace(state=SimpleNamespace(cfg=SimpleNamespace(data_dir=tmp_path), peer_connection_state={}))
	received: list[int] = []

	def _uvicorn_handler(signum, _frame) -> None:
		received.append(signum)

	async def _run() -> None:
		async with main._lifespan(app):
			signal.raise_signal(signal.SIGTERM)
			await asyncio.wait_for(app.state.shutdown_signal_event.wait(), timeout=5)
			assert received == [signal.SIGTERM]
		assert signal.getsignal(signal.SIGTERM) is _uvicorn_handler

	original = signal.signal(signal.SIGTERM, _uvicorn_handler)
	try:
		asyncio.run(_run())
	finally:
		signal.signal(signal.SIGTERM, original)


@pytest.mark.parametrize(("marker", "in_container"), [("docker", True), ("podman", True), (None, False)])
def test_host_network_check_runs_for_docker_and_podman_markers(monkeypatch, tmp_path: Path, marker, in_container):
	"""Either container marker file arms the host-network check; without one the check is skipped."""
	import asyncio

	from app import main

	docker, podman = tmp_path / "dockerenv", tmp_path / "containerenv"
	{"docker": docker, "podman": podman}.get(marker, tmp_path / "none").touch()
	monkeypatch.setattr(main, "_CONTAINER_MARKER_FILES", (docker, podman))
	monkeypatch.delenv("WIREBUDDY_SKIP_NETWORK_CHECK", raising=False)
	calls: list[tuple] = []

	async def _fake_run(*args, **_kwargs):
		calls.append(args)
		raise main.StartupFatalError("probe reached")

	monkeypatch.setattr(main, "run_command", _fake_run)
	if in_container:
		with pytest.raises(main.StartupFatalError, match="probe reached"):
			asyncio.run(main._verify_host_network_mode())
	else:
		asyncio.run(main._verify_host_network_mode())
	assert bool(calls) is in_container


def test_startup_refuses_an_sqlite_below_the_minimum(monkeypatch):
	monkeypatch.setattr(sqlite3, "sqlite_version_info", (3, 46, 0))

	with pytest.raises(UnsupportedRuntimeError, match=r"3\.46\.1"):
		asyncio.run(_lifespan(FastAPI()).__aenter__())
