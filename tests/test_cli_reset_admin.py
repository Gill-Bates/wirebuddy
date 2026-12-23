#!/usr/bin/env python3
#
# tests/test_cli_reset_admin.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""``python -m app.cli reset-admin``: the offline recovery path for a locked-out administrator."""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import cli
from app.db.sqlite_runtime import close_connection, connect, transaction
from app.db.sqlite_schema import init_schema
from app.db.sqlite_settings import get_setting, set_setting
from app.db.sqlite_users import create_user, get_user_by_id
from app.utils.backup_lock import acquire_restore_guard
from app.utils.crypto import verify_password


@pytest.fixture
def data(tmp_path, monkeypatch):
	db_path = tmp_path / "wirebuddy.db"
	conn = connect(db_path)
	init_schema(conn)
	admin = create_user(conn, "admin", "old-password", is_admin=True)
	create_user(conn, "viewer", "old-password")
	conn.execute(
		"UPDATE users SET otp_secret = 's', otp_enabled = 1, otp_recovery_codes = '[]', passkey_enabled = 1, "
		"passkey_pending = 1, auth_method = 'password_mfa' WHERE id = ?",
		(admin,),
	)
	conn.execute(
		"INSERT INTO passkeys (user_id, credential_id, public_key, created_at) VALUES (?, 'c', x'00', '2026-01-01')",
		(admin,),
	)
	conn.execute(
		"INSERT INTO auth_tokens (user_id, token_hash, expires_at, max_expires_at, created_at) VALUES (?, 'h', '2099-01-01', '2099-01-01', '2026-01-01')",
		(admin,),
	)
	conn.execute(
		"INSERT INTO passkey_challenges (challenge, ceremony_type, user_id, username, expires_at, created_at) "
		"VALUES ('ch', 'authentication', ?, 'admin', 9e9, 1)",
		(admin,),
	)
	conn.execute("INSERT INTO login_attempts (ip_address, failed_count, last_attempt_at, created_at) VALUES ('ip:x', 9, '2026-01-01', '2026-01-01')")
	conn.commit()
	monkeypatch.setattr(cli, "get_config", lambda: SimpleNamespace(db_path=db_path, data_dir=tmp_path))
	yield conn, admin, tmp_path
	close_connection(conn)


def _count(conn, table):
	return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_reset_replaces_every_sign_in_method_and_is_audited(data, capsys):
	conn, admin, data_dir = data

	assert cli.main(["reset-admin", "Admin"]) == 0

	password = re.search(r"Temporary password for admin: (\S+)", capsys.readouterr().out)[1]
	user = get_user_by_id(conn, admin)
	assert verify_password(password, user["password_hash"])
	assert (user["must_change_password"], user["otp_enabled"], user["passkey_enabled"], user["passkey_pending"]) == (1, 0, 0, 0)
	assert user["otp_secret"] is None and user["otp_recovery_codes"] is None
	assert user["auth_method"] == "password"
	assert [_count(conn, table) for table in ("passkeys", "auth_tokens", "login_attempts", "passkey_challenges")] == [0, 0, 0, 0]
	audit = (data_dir / "audit.log").read_text()
	assert f"ADMIN_ACCESS_RESET user_id={admin}" in audit
	assert password not in audit
	assert (data_dir / "audit.log").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("username", ["viewer", "nobody"])
def test_reset_refuses_anything_but_an_active_admin(data, username):
	conn, _admin, data_dir = data

	assert cli.main(["reset-admin", username]) == 1

	assert _count(conn, "auth_tokens") == 1
	assert not (data_dir / "audit.log").exists()


def _assert_untouched(conn, admin):
	user = get_user_by_id(conn, admin)
	assert verify_password("old-password", user["password_hash"])
	assert user["otp_enabled"] == 1
	assert [_count(conn, table) for table in ("passkeys", "auth_tokens", "login_attempts")] == [1, 1, 1]


def test_reset_refuses_a_disabled_admin(data):
	conn, admin, data_dir = data
	conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (admin,))
	conn.commit()

	assert cli.main(["reset-admin", "admin"]) == 1

	_assert_untouched(conn, admin)
	assert not (data_dir / "audit.log").exists()


def test_reset_keeps_the_sessions_and_passkeys_of_other_accounts(data):
	conn, _admin, _data_dir = data
	other = create_user(conn, "other", "old-password", is_admin=True)
	conn.execute("INSERT INTO passkeys (user_id, credential_id, public_key, created_at) VALUES (?, 'o', x'00', '2026-01-01')", (other,))
	conn.execute(
		"INSERT INTO auth_tokens (user_id, token_hash, expires_at, max_expires_at, created_at) VALUES (?, 'o', '2099-01-01', '2099-01-01', '2026-01-01')",
		(other,),
	)
	conn.commit()

	assert cli.main(["reset-admin", "admin"]) == 0

	for table in ("passkeys", "auth_tokens"):
		assert [row[0] for row in conn.execute(f"SELECT user_id FROM {table}")] == [other]


def test_reset_changes_nothing_when_the_audit_record_cannot_be_written(data):
	conn, admin, data_dir = data
	(data_dir / "audit.log").symlink_to(data_dir / "elsewhere")

	assert cli.main(["reset-admin", "admin"]) == 1

	_assert_untouched(conn, admin)
	assert not (data_dir / "elsewhere").exists()


@pytest.mark.parametrize("failure", ["short write", "fsync"])
def test_reset_changes_nothing_when_the_audit_record_is_not_durable(data, monkeypatch, failure):
	conn, admin, data_dir = data
	(data_dir / "audit.log").write_text("earlier record\n")
	write, fsync = cli.os.write, cli.os.fsync
	calls = []

	def failing_fsync(fd):
		calls.append(fd)
		if len(calls) == 1:
			raise OSError("fsync failed")
		fsync(fd)

	if failure == "fsync":
		monkeypatch.setattr(cli.os, "fsync", failing_fsync)
	else:
		monkeypatch.setattr(cli.os, "write", lambda fd, record: write(fd, record[:-1]))

	assert cli.main(["reset-admin", "admin"]) == 1

	_assert_untouched(conn, admin)
	assert (data_dir / "audit.log").read_text() == "earlier record\n"


def test_reset_is_refused_while_a_restore_holds_the_lock(data, capsys):
	conn, admin, data_dir = data

	with acquire_restore_guard(data_dir):
		assert cli.main(["reset-admin", "admin"]) == 1

	assert capsys.readouterr().err.startswith("error:")
	_assert_untouched(conn, admin)
	assert not (data_dir / "audit.log").exists()


def test_failed_commit_is_audited_as_failed(data, monkeypatch):
	conn, admin, data_dir = data

	@contextmanager
	def failing_commit(connection, *, immediate=False):
		with transaction(connection, immediate=immediate):
			yield
			raise sqlite3.OperationalError("disk I/O error")

	monkeypatch.setattr(cli, "transaction", failing_commit)

	assert cli.main(["reset-admin", "admin"]) == 1

	_assert_untouched(conn, admin)
	assert f"ADMIN_ACCESS_RESET_FAILED user_id={admin}" in (data_dir / "audit.log").read_text()


def test_web_application_never_imports_the_cli():
	app_dir = Path(cli.__file__).parent
	importers = [
		path.name
		for path in app_dir.rglob("*.py")
		if path.name != "cli.py" and any(s in path.read_text() for s in ("app.cli", "from .cli", "from ..cli", "import cli"))
	]
	assert importers == []


def test_reset_access_clears_the_stored_url_and_https_flag(data, capsys):
	conn, _admin, data_dir = data
	set_setting(conn, "public_origin", "https://vpn.example.com")
	set_setting(conn, "require_https_auth", "1")

	assert cli.main(["reset-access"]) == 0

	assert get_setting(conn, "public_origin") is None and get_setting(conn, "require_https_auth") is None
	assert "ACCESS_SETTINGS_RESET by=container-shell" in (data_dir / "audit.log").read_text()
