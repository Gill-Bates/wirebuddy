#!/usr/bin/env python3
#
# tests/test_acme_account.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""ACME account metadata is kept apart per ACME server (shared account key)."""

from __future__ import annotations

from pathlib import Path

from app.api.acme import ACME_DIRECTORY_PROD, ACME_DIRECTORY_STAGING, ACMEClient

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
