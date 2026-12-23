#!/usr/bin/env python3
#
# tests/test_acme_account.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""ACME account metadata is kept apart per ACME server (shared account key)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from app.api.acme import ACME_DIRECTORY_PROD, ACME_DIRECTORY_STAGING, ACMEClient, _read_valid_challenges

_PROD_URL = "https://acme-v02.api.letsencrypt.org/acme/acct/111"
_STAGING_URL = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/222"


def test_each_acme_environment_reuses_only_its_own_account(tmp_path: Path) -> None:
	prod = ACMEClient(ACME_DIRECTORY_PROD, tmp_path)
	staging = ACMEClient(ACME_DIRECTORY_STAGING, tmp_path)
	assert prod.account_key_path == staging.account_key_path

	prod._save_account_metadata(_PROD_URL, "thumb")
	assert staging._load_existing_account_url("thumb") is None
	staging._save_account_metadata(_STAGING_URL, "thumb")

	assert ACMEClient(ACME_DIRECTORY_PROD, tmp_path)._load_existing_account_url("thumb") == _PROD_URL
	assert ACMEClient(ACME_DIRECTORY_STAGING, tmp_path)._load_existing_account_url("thumb") == _STAGING_URL


def test_legacy_shared_account_of_another_server_is_not_reused(tmp_path: Path) -> None:
	prod = ACMEClient(ACME_DIRECTORY_PROD, tmp_path)
	prod._save_account_metadata(_STAGING_URL, "thumb")

	assert prod._load_existing_account_url("thumb") is None
	assert not prod.account_url_path.exists()


def test_corrupt_challenge_entries_are_ignored_without_dropping_valid_entries(tmp_path: Path) -> None:
	challenge_file = tmp_path / ".challenges.json"
	now = time.time()
	challenge_file.write_text(
		json.dumps(
			{
				"valid": {"key_auth": "valid.key", "expires": now + 60},
				"expired": {"key_auth": "expired.key", "expires": now - 1},
				"missing-key-auth": {"expires": now + 60},
				"empty-key-auth": {"key_auth": "", "expires": now + 60},
				"string-expiry": {"key_auth": "bad.key", "expires": "later"},
				"boolean-expiry": {"key_auth": "bad.key", "expires": True},
				"infinite-expiry": {"key_auth": "bad.key", "expires": float("inf")},
				"oversized-expiry": {"key_auth": "bad.key", "expires": 10**400},
				"invalid/token": {"key_auth": "bad.key", "expires": now + 60},
				"not-an-entry": "bad",
			}
		)
	)

	assert _read_valid_challenges(challenge_file) == {"valid": {"key_auth": "valid.key", "expires": json.loads(challenge_file.read_text())["valid"]["expires"]}}


def test_non_object_challenge_document_is_ignored(tmp_path: Path) -> None:
	challenge_file = tmp_path / ".challenges.json"
	challenge_file.write_text(json.dumps([{"key_auth": "valid.key", "expires": time.time() + 60}]))

	assert _read_valid_challenges(challenge_file) == {}
