#!/usr/bin/env python3
#
# tests/test_logging_cleanup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Characterize logging normalization in app.utils.logging_setup."""

import logging

import pytest

from app.utils import logging_setup


def test_setup_logging_attaches_filters_once():
	logging_setup.setup_logging("INFO")
	logging_setup.setup_logging("INFO")
	filters = [f for f in logging.getLogger("uvicorn.access").filters if isinstance(f, logging_setup._StaticFileAccessFilter)]
	assert len(filters) == 1


def test_uvicorn_log_config_routes_through_root_handler():
	import logging.config

	from app.server import _UVICORN_LOG_CONFIG, UvicornMessageFilter

	logging_setup.setup_logging("INFO")
	logging.config.dictConfig(_UVICORN_LOG_CONFIG)
	for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
		assert logging.getLogger(name).handlers == []
		assert logging.getLogger(name).propagate
	assert any(isinstance(f, UvicornMessageFilter) for f in logging.getLogger("uvicorn.error").filters)


def _access_record(path: str) -> logging.LogRecord:
	return logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "GET %s HTTP/1.1" 200', ("127.0.0.1", path), None)


@pytest.mark.parametrize(("level", "kept"), [("INFO", False), ("DEBUG", True)])
def test_static_access_lines_are_hidden_at_info_and_kept_at_debug(level, kept):
	logging_setup.setup_logging(level)
	try:
		access = logging.getLogger("uvicorn.access")
		static = _access_record("/static/css/app.css")
		assert bool(access.filter(static)) is kept
		if kept:
			assert static.levelno == logging.DEBUG
			assert static.levelname == "DEBUG"
		page = _access_record("/api/peers")
		assert access.filter(page)
		assert page.levelno == logging.INFO
	finally:
		logging_setup.setup_logging("INFO")
