#!/usr/bin/env python3
#
# app/utils/access_settings.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Public URL and HTTPS-only authentication: environment over database over unset."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from .coerce import coerce_db_bool

_log = logging.getLogger(__name__)

PUBLIC_ORIGIN_ENV = "WIREBUDDY_PUBLIC_ORIGIN"
REQUIRE_HTTPS_AUTH_ENV = "WIREBUDDY_REQUIRE_HTTPS_AUTH"
PUBLIC_ORIGIN_KEY = "public_origin"
REQUIRE_HTTPS_AUTH_KEY = "require_https_auth"
ACCESS_SETTING_KEYS = (PUBLIC_ORIGIN_KEY, REQUIRE_HTTPS_AUTH_KEY, "gui_https_enabled")

_HOSTNAME = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*")
_ENV_TRUE_VALUES = frozenset({"1", "true", "yes"})


def normalize_origin(raw: str) -> str:
	"""Return *raw* as ``scheme://host[:port]`` without default port.

	Raises:
		ValueError: *raw* is not a plain HTTP(S) origin.
	"""
	parsed = urlsplit(raw.strip())
	scheme = parsed.scheme.lower()
	host = (parsed.hostname or "").rstrip(".")
	port = parsed.port
	if scheme not in ("http", "https") or not host:
		raise ValueError("The URL must start with http:// or https:// and name a host")
	if "@" in parsed.netloc or parsed.path not in ("", "/") or "?" in raw or "#" in raw:
		raise ValueError("The URL must not contain credentials, a path, a query or a fragment")
	if ":" in host:
		host = f"[{ipaddress.IPv6Address(host).compressed}]"
	elif len(host) > 253 or not _HOSTNAME.fullmatch(host):
		raise ValueError("The URL has an invalid host name")
	default_port = 443 if scheme == "https" else 80
	return f"{scheme}://{host}" if port in (None, default_port) else f"{scheme}://{host}:{port}"


def env_locks(name: str) -> bool:
	"""Return True when the environment variable *name* overrides the database setting."""
	return bool(os.environ.get(name, "").strip())


def resolve_access_settings(stored: Mapping[str, str]) -> tuple[str, bool]:
	"""Return the effective ``(public_origin, require_https_auth)``; unusable stored values are ignored."""
	public_origin = os.environ.get(PUBLIC_ORIGIN_ENV, "").strip()
	if not public_origin and (value := stored.get(PUBLIC_ORIGIN_KEY, "")):
		try:
			public_origin = normalize_origin(value)
		except ValueError as exc:
			_log.warning("Ignoring the stored public URL %r: %s", value, exc)
		if public_origin.startswith("http://") and coerce_db_bool(stored.get("gui_https_enabled")):
			_log.warning("Ignoring the stored public URL %r: the web interface serves HTTPS", value)
			public_origin = ""

	if env_flag := os.environ.get(REQUIRE_HTTPS_AUTH_ENV, "").strip():
		return public_origin, env_flag.lower() in _ENV_TRUE_VALUES
	return public_origin, coerce_db_bool(stored.get(REQUIRE_HTTPS_AUTH_KEY))


def read_stored_access_settings(db_path: Path) -> dict[str, str]:
	"""Read the stored values without creating or changing the database; empty when unreadable."""
	if not db_path.is_file():
		return {}
	try:
		with closing(sqlite3.connect(f"{db_path.absolute().as_uri()}?mode=ro", uri=True, timeout=30)) as conn:
			rows = conn.execute("SELECT key, value FROM settings WHERE key IN (?, ?, ?)", ACCESS_SETTING_KEYS).fetchall()
	except sqlite3.Error as exc:
		if "no such table" not in str(exc):
			_log.warning("Cannot read the stored access settings, using the environment only: %s", exc)
		return {}
	return {str(key): str(value) for key, value in rows if value is not None}
