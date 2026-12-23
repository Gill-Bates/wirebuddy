#!/usr/bin/env python3
#
# app/utils/key_domains.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

r"""Key-domain separation for ``WIREBUDDY_SECRET_KEY``.

Inventory of how the master key is used (each purpose gets its own derivation
context, so a value computed for one purpose can never be replayed for another):

- Vault encryption (``utils/vault.py``): PBKDF2 + HKDF with ``wirebuddy-vault-v2``
  (and ``vault:1`` per-row PBKDF2 for legacy rows). Already domain separated.
- Backup HMAC: ``SHA256(wirebuddy-backup-hmac\\0 || key)`` (unchanged format).
- Recovery-code digests (``utils/recovery_codes.py``): ``SHA256(wirebuddy-recovery-code-v1\\0 || key)``.
  The key comes only from ``WIREBUDDY_SECRET_KEY`` (never stored in the database), so a
  restored backup verifies its codes whenever the same secret key is configured, as for OTP secrets.
- Passkey user handle (``utils/passkeys.py``): ``SHA256(wirebuddy-passkey-user-handle-v1\\0 || key)`` is the key of
  the toolkit's ``derive_user_handle``. Credentials registered before this domain existed carry the older handle
  ``HMAC-SHA256(master key, user_id)``; WireBuddy never compares the presented handle, so both keep working.

The derived keys are short-lived values; the raw master key is never used as an
HMAC key directly.
"""

from __future__ import annotations

import hashlib

__all__ = [
	"BACKUP_HMAC_CONTEXT",
	"PASSKEY_USER_HANDLE_CONTEXT",
	"RECOVERY_CODE_CONTEXT",
	"derive_backup_hmac_key",
	"derive_passkey_user_handle_key",
	"derive_recovery_code_key",
]

BACKUP_HMAC_CONTEXT = b"wirebuddy-backup-hmac\0"
PASSKEY_USER_HANDLE_CONTEXT = b"wirebuddy-passkey-user-handle-v1\0"
RECOVERY_CODE_CONTEXT = b"wirebuddy-recovery-code-v1\0"


def _derive(context: bytes, master_secret: str) -> bytes:
	secret = str(master_secret or "")
	if not secret:
		raise RuntimeError("WIREBUDDY_SECRET_KEY is required")
	return hashlib.sha256(context + secret.encode("utf-8")).digest()


def derive_backup_hmac_key(master_secret: str) -> bytes:
	"""Return the backup-integrity HMAC key for ``master_secret``."""
	return _derive(BACKUP_HMAC_CONTEXT, master_secret)


def derive_recovery_code_key(master_secret: str) -> bytes:
	"""Return the keyed-digest key for stored recovery codes for ``master_secret``."""
	return _derive(RECOVERY_CODE_CONTEXT, master_secret)


def derive_passkey_user_handle_key(master_secret: str) -> bytes:
	"""Return the key for WebAuthn user handles for ``master_secret``."""
	return _derive(PASSKEY_USER_HANDLE_CONTEXT, master_secret)
