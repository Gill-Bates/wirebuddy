#!/usr/bin/env python3
#
# app/cli.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Local administration commands, run from a shell inside the container.

Nothing here is reachable over the network: the web application never imports this module.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import sqlite3
import sys
from pathlib import Path

from .db.sqlite_runtime import close_connection, connect, transaction
from .db.sqlite_settings import delete_setting
from .db.sqlite_users import get_user_by_username, reset_admin_access
from .utils.access_settings import PUBLIC_ORIGIN_KEY, REQUIRE_HTTPS_AUTH_KEY
from .utils.backup_lock import acquire_restore_read_guard
from .utils.config import get_config
from .utils.crypto import hash_password
from .utils.time import utcnow

__all__ = ["main"]

_AUDIT_FILE = "audit.log"
_TEMP_PASSWORD_BYTES = 12


class ResetError(Exception):
	"""The requested account cannot be reset."""


def _audit(data_dir: Path, event: str, user_id: int | None = None) -> None:
	"""Append one audit record to ``<data-dir>/audit.log`` and echo it to stderr."""
	target = "" if user_id is None else f" user_id={user_id}"
	line = f"{utcnow().isoformat()} {event}{target} by=container-shell os_uid={os.getuid()}\n"
	flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
	fd = os.open(data_dir / _AUDIT_FILE, flags, 0o600)
	try:
		record = line.encode()
		length = os.fstat(fd).st_size
		try:
			if os.write(fd, record) != len(record):
				raise OSError(f"short write to {data_dir / _AUDIT_FILE}")
			os.fsync(fd)
		except OSError:
			# A record that is not durable must not remain, neither whole nor in part.
			with contextlib.suppress(OSError):
				os.ftruncate(fd, length)
				os.fsync(fd)
			raise
	finally:
		os.close(fd)
	sys.stderr.write(line)


def _reset_admin(db_path: Path, data_dir: Path, username: str) -> str:
	"""Reset one active administrator and return the temporary password."""
	if not db_path.is_file():
		raise ResetError(f"no database at {db_path}")
	password = secrets.token_urlsafe(_TEMP_PASSWORD_BYTES)
	password_hash = hash_password(password)
	# A concurrent restore would otherwise replace the database and silently drop the reset.
	with acquire_restore_read_guard(data_dir):
		conn = connect(db_path)
		try:
			# The audit record is written before the commit, so an unwritable audit log blocks the reset.
			user_id = None
			try:
				with transaction(conn, immediate=True):
					user = get_user_by_username(conn, username.strip().lower())
					if user is None or not user["is_admin"] or not user["is_active"]:
						raise ResetError(f"{username!r} is not an active administrator")
					reset_admin_access(conn, int(user["id"]), str(user["username"]), password_hash)
					_audit(data_dir, "ADMIN_ACCESS_RESET", int(user["id"]))
					user_id = int(user["id"])
			except sqlite3.Error:
				if user_id is not None:
					_audit(data_dir, "ADMIN_ACCESS_RESET_FAILED", user_id)
				raise
		finally:
			close_connection(conn)
	return password


def _reset_access(db_path: Path, data_dir: Path) -> None:
	"""Delete the stored public URL and HTTPS-only flag."""
	if not db_path.is_file():
		raise ResetError(f"no database at {db_path}")
	with acquire_restore_read_guard(data_dir):
		conn = connect(db_path)
		try:
			with transaction(conn, immediate=True):
				delete_setting(conn, PUBLIC_ORIGIN_KEY)
				delete_setting(conn, REQUIRE_HTTPS_AUTH_KEY)
				_audit(data_dir, "ACCESS_SETTINGS_RESET")
		finally:
			close_connection(conn)


def main(argv: list[str] | None = None) -> int:
	"""Run the command line interface and return the exit code."""
	parser = argparse.ArgumentParser(prog="python -m app.cli", description="WireBuddy local administration.")
	commands = parser.add_subparsers(dest="command", required=True)
	reset = commands.add_parser(
		"reset-admin",
		help="reset the access of one administrator",
		description=("Set a temporary password, turn off 2FA, delete the passkeys and sessions of one active administrator and clear all login lockouts."),
	)
	reset.add_argument("username")
	commands.add_parser(
		"reset-access",
		help="clear the public URL and the HTTPS-only sign-in setting",
		description="Delete the stored public URL and HTTPS-only sign-in setting; restart WireBuddy afterwards.",
	)
	args = parser.parse_args(argv)

	cfg = get_config()
	try:
		if args.command == "reset-access":
			_reset_access(cfg.db_path, cfg.data_dir)
			sys.stdout.write("Public URL and HTTPS-only sign-in cleared. Restart WireBuddy. Environment variables still apply.\n")
			return 0
		password = _reset_admin(cfg.db_path, cfg.data_dir, args.username)
	except (ResetError, OSError, RuntimeError, sqlite3.Error) as exc:
		sys.stderr.write(f"error: {exc}\n")
		return 1
	sys.stdout.write(
		f"Temporary password for {args.username.strip().lower()}: {password}\nSign in and change it now. 2FA and passkeys are off; set them up again.\n"
	)
	return 0


if __name__ == "__main__":
	sys.exit(main())
