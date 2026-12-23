#!/usr/bin/env python3
#
# tests/test_recovery_codes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Recovery codes in the auth-toolkit format: issue, consume, re-issue, backup and restore."""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path

from app.api import backup
from app.db.sqlite_users import (
	confirm_user_otp,
	create_user,
	set_user_otp_secret,
	update_user_recovery_codes_if_current,
)
from app.utils.key_domains import derive_recovery_code_key
from app.utils.recovery_codes import RECOVERY_FORMAT, has_unkeyed_set, issue_recovery_codes, use_recovery_code

SECRET_KEY = "k" * 48
_LEGACY_HASH = "9f9f5111f7b27a781f1f1ddde5ebc2dd2b796bfc7365c9c28b548e564176929f"  # sha256("0123456789abcdef")


def test_issued_set_is_a_keyed_envelope_without_plaintext():
	codes, stored = issue_recovery_codes(SECRET_KEY)
	envelope = json.loads(stored)
	assert envelope["format"] == RECOVERY_FORMAT and len(envelope["codes"]) == len(codes) == 8
	assert not any(code in stored for code in codes)
	assert has_unkeyed_set(stored) is False


def test_codes_are_consumed_once_and_only_with_the_same_key():
	codes, stored = issue_recovery_codes(SECRET_KEY)
	assert use_recovery_code(codes[0], stored, "z" * 48) == (False, stored)
	ok, after = use_recovery_code(f" {codes[0].upper()} ", stored, SECRET_KEY)
	assert ok is True
	assert len(json.loads(after)["codes"]) == 7
	assert use_recovery_code(codes[0], after, SECRET_KEY) == (False, after)
	assert use_recovery_code(codes[1], after, SECRET_KEY)[0] is True
	assert use_recovery_code("", stored, SECRET_KEY)[0] is False


def test_recovery_key_is_its_own_domain():
	assert derive_recovery_code_key(SECRET_KEY) != derive_recovery_code_key("z" * 48)
	from app.utils.key_domains import derive_backup_hmac_key

	assert derive_recovery_code_key(SECRET_KEY) not in {derive_backup_hmac_key(SECRET_KEY)}


def test_no_code_or_digest_is_logged(caplog):
	codes, stored = issue_recovery_codes(SECRET_KEY)
	with caplog.at_level(logging.DEBUG):
		use_recovery_code(codes[0], stored, SECRET_KEY)
		use_recovery_code("0" * 16, stored, SECRET_KEY)
	assert codes[0] not in caplog.text and json.loads(stored)["codes"][0] not in caplog.text


_PLAINTEXT_ROW = json.dumps(["0123456789abcdef", "fedcba9876543210"])
_LEGACY_ROWS = [json.dumps([_LEGACY_HASH]), _PLAINTEXT_ROW, json.dumps(["not-a-code"])]


def test_old_format_sets_never_match_and_stay_untouched(caplog):
	with caplog.at_level(logging.DEBUG):
		for stored in _LEGACY_ROWS:
			for candidate in ("0123456789abcdef", " 0123456789ABCDEF ", "fedcba9876543210", "", "\u00e4" * 16):
				assert use_recovery_code(candidate, stored, SECRET_KEY) == (False, stored)
	assert _LEGACY_HASH not in caplog.text and "0123456789abcdef" not in caplog.text
	for stored in (None, "", "not json", "{}", '{"format": "other", "codes": []}', '{"format": "keyed-v1"}'):
		assert use_recovery_code("0123456789abcdef", stored, SECRET_KEY) == (False, stored)


def test_old_format_detection_flags_only_non_empty_bare_lists():
	for stored in _LEGACY_ROWS:
		assert has_unkeyed_set(stored) is True
	_, keyed = issue_recovery_codes(SECRET_KEY)
	for stored in (keyed, None, "", "[]", "garbage", '{"format": "keyed-v1", "codes": []}'):
		assert has_unkeyed_set(stored) is False


def test_users_page_marks_only_old_format_sets(conn, monkeypatch):
	"""The list view stays free of digests; the flag comes from the separate recovery-set lookup."""
	from app.db.sqlite_users import get_all_users, get_enabled_otp_recovery_sets

	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", SECRET_KEY)
	flags = {}
	for name, stored in (("old", _LEGACY_ROWS[0]), ("new", issue_recovery_codes(SECRET_KEY)[1]), ("none", None)):
		user_id = create_user(conn, name, "pw-with-enough-length-1!")
		assert set_user_otp_secret(conn, user_id, "JBSWY3DPEHPK3PXP")
		if stored is not None:
			assert confirm_user_otp(conn, user_id, stored)
	sets = get_enabled_otp_recovery_sets(conn)
	for row in get_all_users(conn):
		assert "otp_recovery_codes" not in dict(row)
		flags[row["username"]] = has_unkeyed_set(sets.get(int(row["id"])))
	assert flags["old"] is True and flags["new"] is False and flags["none"] is False


def test_reissue_replaces_an_old_format_set_at_once(conn, monkeypatch):
	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", SECRET_KEY)
	user_id = create_user(conn, "alice", "pw-with-enough-length-1!")
	assert set_user_otp_secret(conn, user_id, "JBSWY3DPEHPK3PXP")
	assert confirm_user_otp(conn, user_id, _PLAINTEXT_ROW)
	assert conn.execute("SELECT otp_recovery_codes FROM users WHERE id = ?", (user_id,)).fetchone()[0] == _PLAINTEXT_ROW
	# Re-issue = disable and enable again: the secret reset drops the whole old set first.
	assert set_user_otp_secret(conn, user_id, "JBSWY3DPEHPK3PXP")
	assert conn.execute("SELECT otp_recovery_codes FROM users WHERE id = ?", (user_id,)).fetchone()[0] is None
	codes, stored = issue_recovery_codes(SECRET_KEY)
	assert confirm_user_otp(conn, user_id, stored)
	current = conn.execute("SELECT otp_recovery_codes FROM users WHERE id = ?", (user_id,)).fetchone()[0]
	assert has_unkeyed_set(current) is False
	assert use_recovery_code("0123456789abcdef", current, SECRET_KEY)[0] is False
	assert use_recovery_code(codes[0], current, SECRET_KEY)[0] is True


def test_consumption_is_compare_and_set_so_a_replayed_code_loses(conn, monkeypatch):
	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", SECRET_KEY)
	user_id = create_user(conn, "bob", "pw-with-enough-length-1!")
	assert set_user_otp_secret(conn, user_id, "JBSWY3DPEHPK3PXP")
	codes, stored = issue_recovery_codes(SECRET_KEY)
	assert confirm_user_otp(conn, user_id, stored)
	_, after = use_recovery_code(codes[0], stored, SECRET_KEY)
	assert update_user_recovery_codes_if_current(conn, user_id, previous_codes=stored, new_codes=after)
	assert not update_user_recovery_codes_if_current(conn, user_id, previous_codes=stored, new_codes=after)


def test_restored_backup_still_verifies_new_format_codes(tmp_path: Path):
	"""The key derives from WIREBUDDY_SECRET_KEY only; the backup carries digests, not the key."""
	from app.db.sqlite_schema import init_schema

	codes, stored = issue_recovery_codes(SECRET_KEY)
	src = tmp_path / "src.db"
	src_conn = sqlite3.connect(str(src))
	src_conn.row_factory = sqlite3.Row
	try:
		init_schema(src_conn)
		src_conn.execute(
			"INSERT INTO users (username, password_hash, otp_enabled, otp_recovery_codes, created_at) VALUES ('carol', 'x', 1, ?, '2026-01-01')",
			(stored,),
		)
		src_conn.commit()
	finally:
		src_conn.close()
	schema_sql = backup._export_sqlite_schema(src)
	data_sql = backup._export_sqlite_data(src)
	assert codes[0] not in data_sql
	data_dir = tmp_path / "fresh-data"
	data_dir.mkdir()
	live = data_dir / "wirebuddy.db"
	extracted = tmp_path / "extracted" / "data"
	extracted.mkdir(parents=True)
	backup._apply_restored_backup(data_dir, live, extracted, schema_sql, data_sql)
	restored = sqlite3.connect(str(live))
	try:
		(restored_value,) = restored.execute("SELECT otp_recovery_codes FROM users WHERE username = 'carol'").fetchone()
	finally:
		restored.close()
	assert restored_value == stored
	assert use_recovery_code(codes[3], restored_value, SECRET_KEY)[0] is True
	assert use_recovery_code(codes[3], restored_value, "a-different-secret-key-0123456789abcd")[0] is False
