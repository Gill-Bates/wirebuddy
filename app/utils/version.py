#!/usr/bin/env python3
#
# app/utils/version.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Version and build information for WireBuddy."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import TypedDict

from gillbates_github_release_checker import (
	ReleaseCheckError,
	ReleaseHttpStatusError,
	ReleaseNetworkError,
	fetch_latest_release,
	is_newer,
	project_version,
)

_log = logging.getLogger(__name__)
_TIMEOUT = 10.0  # Socket timeout per operation, not a total deadline

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_DIST_NAME = "wirebuddy"  # pyproject distribution name, for the installed fallback

_VERSION_CACHE: str | None = None
_BUILD_INFO_CACHE: str | None = None
GITHUB_REPO = "Gill-Bates/wirebuddy"

# Last successful result (else the last failure) and the time of the last attempt, on the
# monotonic clock so an NTP step cannot extend or expire the intervals.
_UPDATE_CHECK_CACHE: UpdateInfo | None = None
_UPDATE_CHECK_TIME: float = 0.0
_UPDATE_CHECK_TTL = 3600  # 1 hour
_FORCED_CHECK_INTERVAL = 60
_DEFAULT_RETRY_AFTER = 900.0
_BLOCKED_UNTIL: float = 0.0
_UPDATE_CHECK_LOCK = threading.Lock()
_MAX_RELEASE_NOTES = 20_000


def get_build_info() -> str:
	"""Get build info (Git commit hash) from BUILD_INFO file. Falls back to 'dev'."""
	global _BUILD_INFO_CACHE
	if _BUILD_INFO_CACHE is not None:
		return _BUILD_INFO_CACHE
	try:
		build_file = _PROJECT_ROOT / "BUILD_INFO"
		if build_file.exists():
			content = build_file.read_text(encoding="utf-8")
			# Parse key=value format to extract GIT_SHA
			for line in content.splitlines():
				if line.startswith("GIT_SHA="):
					_BUILD_INFO_CACHE = line.split("=", 1)[1].strip()
					return _BUILD_INFO_CACHE
			# Fallback: use entire content if no GIT_SHA key found (the format the Dockerfile writes)
			_BUILD_INFO_CACHE = content.strip()
		else:
			_BUILD_INFO_CACHE = "dev"
	except Exception:
		_BUILD_INFO_CACHE = "dev"
	return _BUILD_INFO_CACHE


def get_version() -> str:
	"""Return the application version: pyproject.toml, then installed distribution metadata, then 'dev'."""
	global _VERSION_CACHE
	if _VERSION_CACHE is None:
		_VERSION_CACHE = project_version(_PROJECT_ROOT / "pyproject.toml", distribution=_DIST_NAME) or "dev"
	return _VERSION_CACHE


VERSION = get_version()
BUILD_INFO = get_build_info()


class UpdateInfo(TypedDict):
	"""Update check result."""

	update_available: bool
	current_version: str
	latest_version: str | None
	release_url: str | None
	release_notes: str | None
	published_at: str | None
	error: str | None


def check_for_updates(force: bool = False) -> UpdateInfo:
	"""Check GitHub for a newer release and return a copy of the cached result.

	A failed check keeps the last successful result. After HTTP 403 or 429 no request is sent until
	GitHub's retry time (15 minutes if unknown) has passed.

	Args:
		force: Ignore the one-hour cache; GitHub is still asked at most once per minute.
	"""
	# Held across the request so concurrent callers cannot multiply it.
	with _UPDATE_CHECK_LOCK:
		return _check_locked(force).copy()


def _check_locked(force: bool) -> UpdateInfo:
	global _UPDATE_CHECK_CACHE, _UPDATE_CHECK_TIME, _BLOCKED_UNTIL
	current_version = get_version()
	now = time.monotonic()
	if _UPDATE_CHECK_CACHE is not None:
		max_age = _FORCED_CHECK_INTERVAL if force else _UPDATE_CHECK_TTL
		if now < _BLOCKED_UNTIL or now - _UPDATE_CHECK_TIME < max_age:
			return _UPDATE_CHECK_CACHE

	result: UpdateInfo = {
		"update_available": False,
		"current_version": current_version,
		"latest_version": None,
		"release_url": None,
		"release_notes": None,
		"published_at": None,
		"error": None,
	}

	if current_version == "dev":
		result["error"] = "Development version - update check disabled"
	else:
		try:
			release = fetch_latest_release(
				GITHUB_REPO,
				user_agent=f"WireBuddy/{current_version}",
				timeout=_TIMEOUT,
				max_notes=_MAX_RELEASE_NOTES,
			)
			result["latest_version"] = release.version
			result["release_url"] = release.html_url
			result["release_notes"] = release.body
			result["published_at"] = release.published_at
			if is_newer(current_version, release.version):
				result["update_available"] = True
				_log.info("Update available: %s -> %s", current_version, release.version)
			else:
				_log.debug("No update available (current: %s, latest: %s)", current_version, release.version)
		except ReleaseHttpStatusError as e:
			if e.status in (403, 429):
				wait = _DEFAULT_RETRY_AFTER if e.retry_after is None else e.retry_after
				_BLOCKED_UNTIL = time.monotonic() + wait
			result["error"] = f"GitHub API error: {e.status}"
			_log.warning("Update check failed: %s", e)
		except ReleaseNetworkError as e:
			if isinstance(e.__cause__, TimeoutError):
				result["error"] = "Connection timeout"
				_log.debug("Update check timed out after %.1fs", _TIMEOUT)
			else:
				result["error"] = f"Network error: {e}"
				_log.debug("Update check failed (network error): %s", e)
		except ReleaseCheckError as e:
			result["error"] = f"Invalid response: {e}"
			_log.warning("Update check failed: %s", e)

	if result["error"] is None or _UPDATE_CHECK_CACHE is None or _UPDATE_CHECK_CACHE["error"] is not None:
		_UPDATE_CHECK_CACHE = result
	_UPDATE_CHECK_TIME = time.monotonic()
	return _UPDATE_CHECK_CACHE
