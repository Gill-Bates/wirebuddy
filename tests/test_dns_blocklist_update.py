#!/usr/bin/env python3
#
# tests/test_dns_blocklist_update.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""``update_blocklists`` reports success explicitly instead of through the domain count."""

from __future__ import annotations

import asyncio

import pytest

from app.dns import unbound_blocklist as bl


@pytest.fixture
def custom_only(tmp_path, monkeypatch):
	monkeypatch.setattr(bl, "get_blocklist_file", lambda: tmp_path / "blocklist.conf")
	monkeypatch.setattr(bl, "set_custom_rules_cache", lambda _rules: None)
	monkeypatch.setattr(bl.unbound_config, "write_custom_client_rules", lambda _rules: None)


def test_custom_only_update_without_static_domains_is_ok(custom_only):
	result = asyncio.run(bl.update_blocklists([], custom_rules_text=""))
	assert (result.ok, result.count) == (True, 0)


def test_custom_only_update_with_blocked_domain_is_ok(custom_only):
	result = asyncio.run(bl.update_blocklists([], custom_rules_text="||example.com^\n"))
	assert (result.ok, result.count) == (True, 1)


def test_failed_client_override_write_is_not_ok_even_with_domains(custom_only, monkeypatch):
	def fail(_rules):
		raise OSError("disk full")

	monkeypatch.setattr(bl.unbound_config, "write_custom_client_rules", fail)
	result = asyncio.run(bl.update_blocklists([], custom_rules_text="||example.com^\n"))
	assert result.ok is False
	assert result.count == 1


def test_unsupported_urls_are_not_ok():
	result = asyncio.run(bl.update_blocklists(["https://example.invalid/unknown.txt"]))
	assert result.ok is False
