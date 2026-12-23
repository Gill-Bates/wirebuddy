#!/usr/bin/env python3
#
# app/utils/logging_setup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Application logging binding over the shared ``gillbates-logging`` package.

The package owns the line format, stream routing and colour. This module adds
the WireBuddy-specific parts: the uvicorn
logger wiring and the static-file access-log downgrade.
"""

from __future__ import annotations

import logging

from gillbates_logging import LineLog

__all__ = ["setup_logging"]

LOG = LineLog("wirebuddy")

_QUIET_LOGGERS = ("hpack", "watchfiles", "python_multipart", "python_multipart.multipart")


class _StaticFileAccessFilter(logging.Filter):
	"""Drop uvicorn access-log records for /static/ paths unless DEBUG is enabled."""

	def filter(self, record: logging.LogRecord) -> bool:
		if "/static/" in record.getMessage():
			if not logging.getLogger("uvicorn.access").isEnabledFor(logging.DEBUG):
				return False
			record.levelno = logging.DEBUG
			record.levelname = "DEBUG"
		return True


def setup_logging(log_level: str) -> None:
	"""Configure unified logging for the entire application (idempotent)."""
	level_name = str(log_level or "INFO").strip().upper()
	valid = isinstance(getattr(logging, level_name, None), int)
	LOG.setup(level_name)
	level = getattr(logging, level_name) if valid else logging.INFO
	if not valid:
		logging.getLogger(__name__).warning("Invalid log level %r, falling back to INFO", log_level)
	# Uvicorn loggers use the root handler and level.
	for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
		logger = logging.getLogger(name)
		logger.handlers.clear()
		logger.setLevel(level)
		logger.propagate = True
	access = logging.getLogger("uvicorn.access")
	if not any(isinstance(f, _StaticFileAccessFilter) for f in access.filters):
		access.addFilter(_StaticFileAccessFilter())
	for name in _QUIET_LOGGERS:
		logging.getLogger(name).setLevel(max(level, logging.WARNING))
