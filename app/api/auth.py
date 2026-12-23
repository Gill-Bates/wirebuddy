#!/usr/bin/env python3
#
# app/api/auth.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Authentication API routes and dependencies.

WireBuddy web mode runs single-worker only.

This module keeps MFA and recovery-download state in per-process memory.
Starting Uvicorn with ``--workers > 1`` would make these caches diverge and
cause intermittent authentication failures.
"""

from __future__ import annotations

import hmac
import io
import ipaddress
import logging
import re
import sqlite3
import threading
import time
import unicodedata
import zipfile
from datetime import UTC, datetime

import gillbates_auth_toolkit as auth_toolkit
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..db.sqlite_auth import (
	clear_login_attempts,
	create_auth_token,
	delete_auth_token,
	delete_user_tokens,
	get_user_by_token,
	is_ip_locked,
	record_failed_login,
	refresh_auth_token,
)
from ..db.sqlite_runtime import transaction
from ..db.sqlite_settings import get_gui_https_enabled
from ..db.sqlite_users import (
	confirm_user_otp,
	consume_otp_step,
	decrypt_otp_secret,
	get_user_by_id,
	get_user_by_username,
	is_account_unchanged,
	update_last_login,
	update_user_recovery_codes_if_current,
)
from ..models.users import (
	LoginRequest,
	MFAVerifyRequest,
	OTPConfirmRequest,
	RecoveryDownloadRequest,
)
from ..utils.coerce import coerce_db_bool
from ..utils.config import get_config
from ..utils.crypto import DUMMY_PASSWORD_HASH, generate_token_expiry, new_token, verify_password
from ..utils.deps import get_conn, request_connection
from ..utils.network import resolve_client_ip
from ..utils.rate_limit import RATE_LIMIT_AUTH, rate_limit
from ..utils.recovery_codes import issue_recovery_codes, use_recovery_code
from ..utils.socket_peer import socket_peer_ip
from .response import ok_response

_log = logging.getLogger(__name__)
_security = HTTPBearer(auto_error=False)

router = APIRouter(tags=["auth"])

_OTP_ISSUER = "WireBuddy"
_MFA_CHALLENGE_TTL_SECONDS = 180
_MAX_MFA_CHALLENGES = 10_000
_MAX_RECOVERY_DOWNLOADS = 1_000
_MAX_MFA_CHALLENGES_PER_USER = 3
_RECOVERY_DOWNLOAD_TTL_SECONDS = 300
_AUTH_COOKIE = "auth_token"
_CSRF_COOKIE = "csrf_token"
_ACCOUNT_CHANGED = "Account changed during sign-in; please sign in again"
_mfa_challenge_cache: dict[str, tuple[int, str, str, str, float]] = {}
_mfa_challenge_cache_lock = threading.Lock()
_recovery_download_cache: dict[str, tuple[int, str, list[str], float]] = {}
_recovery_download_cache_lock = threading.Lock()

# Cookie-based auth allowed on UI and API routes.
# CSRF validation for UI mutations is enforced by CSRFMiddleware.
_COOKIE_AUTH_PREFIXES = ("/ui", "/api", "/status", "/swagger")
_COOKIE_AUTH_PREFIXES_NORMALIZED = tuple(prefix.rstrip("/") for prefix in _COOKIE_AUTH_PREFIXES)
# The session cookie has Path=/, so the root and login pages also need to see it
# (exact match only, not as prefixes) to detect an already signed-in user.
_COOKIE_AUTH_EXACT_PATHS = frozenset({"/", "/login"})

# Paths a user with a pending mandatory password change may still reach.
_PASSWORD_CHANGE_ALLOWED_PATHS = frozenset(
	{
		"/ui/change-password",
		"/api/users/me/complete-required-change",
		"/api/logout",
	}
)


def _is_trusted_proxy_ip(ip_text: str) -> bool:
	"""Return True when the socket IP belongs to a configured trusted-proxy CIDR.

	Resolved lazily from ``get_config()`` (populated from
	``WIREBUDDY_TRUSTED_PROXIES``, default loopback) rather than read at
	import time, so ``settings.env`` values are respected regardless of
	module import order.
	"""
	from ..utils.config import get_config

	return get_config().is_trusted_proxy_ip(ip_text)


def _store_mfa_challenge(user_id: int, username: str, client_ip: str, password_hash: str) -> str:
	"""Store one-time MFA challenge and return challenge token.

	Raises HTTPException(503) if cache is full or user has too many pending challenges.
	"""
	token = new_token()
	expires_at = time.monotonic() + _MFA_CHALLENGE_TTL_SECONDS
	with _mfa_challenge_cache_lock:
		now = time.monotonic()
		# Cleanup expired entries
		expired = [key for key, value in _mfa_challenge_cache.items() if value[4] <= now]
		for key in expired:
			_mfa_challenge_cache.pop(key, None)

		# Check global cache size limit (DoS protection)
		if len(_mfa_challenge_cache) >= _MAX_MFA_CHALLENGES:
			raise HTTPException(status_code=503, detail="Service busy, try again later")

		# Check per-user limit (prevent single user from exhausting cache)
		user_challenges = sum(1 for entry in _mfa_challenge_cache.values() if entry[0] == user_id)
		if user_challenges >= _MAX_MFA_CHALLENGES_PER_USER:
			raise HTTPException(status_code=429, detail="Too many pending MFA challenges, complete or wait for expiration")

		_mfa_challenge_cache[token] = (user_id, username, client_ip, password_hash, expires_at)
	return token


def _consume_mfa_challenge(token: str, username: str, client_ip: str) -> tuple[int, str] | None:
	"""Consume one-time MFA challenge token and return (user_id, verified password hash) when valid."""
	with _mfa_challenge_cache_lock:
		entry = _mfa_challenge_cache.pop(token, None)
	if not entry:
		return None
	user_id, expected_username, expected_ip, password_hash, expires_at = entry
	if expires_at <= time.monotonic():
		return None
	# Use constant-time comparison to prevent timing oracle on username/IP
	if not hmac.compare_digest(expected_username.encode(), username.encode()):
		return None
	if not hmac.compare_digest(expected_ip.encode(), client_ip.encode()):
		return None
	return user_id, password_hash


def store_recovery_download(user_id: int, username: str, codes: list[str]) -> str:
	"""Store one-time recovery download payload and return a token.

	Raises HTTPException(503) if cache is full.
	"""
	token = new_token()
	expires_at = time.monotonic() + _RECOVERY_DOWNLOAD_TTL_SECONDS
	with _recovery_download_cache_lock:
		# Opportunistic cleanup of expired entries.
		now = time.monotonic()
		expired = [key for key, value in _recovery_download_cache.items() if value[3] <= now]
		for key in expired:
			_recovery_download_cache.pop(key, None)

		# Check global cache size limit (DoS protection)
		if len(_recovery_download_cache) >= _MAX_RECOVERY_DOWNLOADS:
			raise HTTPException(status_code=503, detail="Service busy, try again later")

		_recovery_download_cache[token] = (user_id, username, list(codes), expires_at)
	return token


def _consume_recovery_download(token: str, user_id: int) -> tuple[str, list[str]] | None:
	"""Consume one-time recovery download payload if token is valid for user."""
	with _recovery_download_cache_lock:
		entry = _recovery_download_cache.pop(token, None)
	if not entry:
		return None
	stored_user_id, username, codes, expires_at = entry
	# Use constant-time comparison for user_id (defense in depth)
	if not hmac.compare_digest(str(stored_user_id), str(user_id)):
		return None
	if expires_at <= time.monotonic():
		return None
	return username, codes


def _allow_cookie_auth_for_path(path: str) -> bool:
	"""Return True if cookie-based auth is allowed for this request path."""
	normalized = path.rstrip("/") or "/"
	if normalized in _COOKIE_AUTH_EXACT_PATHS:
		return True
	return any(normalized == prefix or normalized.startswith(prefix + "/") for prefix in _COOKIE_AUTH_PREFIXES_NORMALIZED)


def _get_client_ip(request: Request) -> str:
	"""Extract the client IP with proxy validation (see ``resolve_client_ip``).

	Raises HTTPException(400) when no usable socket address exists. The rate
	limiter shares the same resolution via ``utils.network.resolve_client_ip``.
	"""
	client_ip = resolve_client_ip(request)
	if client_ip is None:
		raise HTTPException(status_code=400, detail="Unable to determine client IP")
	return client_ip


def _is_https(request: Request) -> bool:
	"""Determine HTTPS while honoring trusted reverse proxy headers.

	Raises HTTPException if client IP cannot be determined (prevents silent
	cookie security degradation).

	Secure cookies are forced on when WIREBUDDY_PUBLIC_ORIGIN uses https://.
	"""
	from ..utils.config import get_config

	if get_config().force_https:
		return True

	if request.url.scheme == "https":
		return True

	# scope["client"] is rewritten from X-Forwarded-For; the captured TCP peer is not.
	socket_ip = socket_peer_ip(request.scope)
	if not socket_ip:
		raise HTTPException(status_code=400, detail="Unable to determine client IP for secure cookie")

	if _is_trusted_proxy_ip(socket_ip):
		return request.headers.get("X-Forwarded-Proto", "").lower() == "https"

	return False


def _is_loopback_peer(request: Request) -> bool:
	"""Return True when the socket peer is a loopback address (127.0.0.0/8, ::1).

	Uses the captured TCP peer (``socket_peer_ip``), never a forwarded header,
	so it cannot be spoofed by a client. Used as the single implicit exception
	to the HTTPS-auth requirement for local development.
	"""
	socket_ip = socket_peer_ip(request.scope)
	if not socket_ip:
		return False
	try:
		return ipaddress.ip_address(socket_ip).is_loopback
	except ValueError:
		return False


def _enforce_https_transport(conn: sqlite3.Connection, request: Request, context: str) -> bool:
	"""Reject plaintext transport when a secure transport is required.

	Returns the detected HTTPS state so callers can reuse it for cookie flags.
	Plaintext is rejected when the GUI is configured for HTTPS or when the
	opt-in ``WIREBUDDY_REQUIRE_HTTPS_AUTH`` flag is set. The only implicit
	exception is a loopback peer, so local HTTP development keeps working even
	with the flag on. Otherwise plain-HTTP LAN deployments keep working and
	only get a warning, matching the historical behaviour.
	"""
	from ..utils.config import get_config

	try:
		is_https = _is_https(request)
	except HTTPException:
		# Client IP undeterminable -> cannot prove a secure transport.
		is_https = False

	if is_https:
		return True

	if _is_loopback_peer(request):
		# Local development over HTTP: never rejected, but still insecure, so
		# the cookie keeps its non-Secure flag.
		return False

	if get_gui_https_enabled(conn) or get_config().require_https_auth:
		_log.warning("HTTPS_REQUIRED_REJECTED context=%s", context)
		raise HTTPException(
			status_code=400,
			detail="This server requires HTTPS for authentication. Contact your administrator.",
		)

	_log.warning(
		"INSECURE_TRANSPORT context=%s - session cookie sent without Secure flag",
		context,
	)
	return False


# ---------------------------------------------------------------------------
# Authentication Dependencies
# ---------------------------------------------------------------------------


def _lookup_user_by_token(
	token: str,
	conn: sqlite3.Connection,
	require_active: bool = True,
	refresh: bool = False,
) -> sqlite3.Row | None:
	"""Helper to get user by token with optional is_active check.

	Args:
		token: The auth token to look up
		conn: Database connection
		require_active: If True, return None for inactive users
		refresh: If True, extend the token's sliding-window expiry (up to max_expires_at)
	"""
	user = get_user_by_token(conn, token)
	if user and require_active and not user["is_active"]:
		return None
	if user and refresh:
		# Extend sliding-window expiry by 1 hour (capped at max_expires_at by DB function)
		refresh_auth_token(conn, token, hours=1)
	return user


def is_password_change_pending(user: sqlite3.Row) -> bool:
	"""Return True if the user must change the password before using the app."""
	return coerce_db_bool(user["must_change_password"])


def is_password_change_exempt_path(path: str) -> bool:
	"""Return True if the path stays reachable while a password change is pending."""
	return (path.rstrip("/") or "/") in _PASSWORD_CHANGE_ALLOWED_PATHS


def _enforce_password_change(request: Request, user: sqlite3.Row) -> None:
	"""Reject API use while an admin-reset or bootstrap password change is pending."""
	if is_password_change_pending(user) and not is_password_change_exempt_path(request.url.path):
		raise HTTPException(status_code=428, detail="Password change required")


def get_current_user_optional(
	request: Request,
	credentials: HTTPAuthorizationCredentials | None = Depends(_security),
	conn: sqlite3.Connection = Depends(get_conn),
) -> sqlite3.Row | None:
	"""Get the authenticated user, or None if not authenticated.

	Note: Still checks is_active to prevent disabled users from accessing resources.
	Cookie-based auth extends the sliding-window session expiry on each request.
	"""
	# 1. Explicit Bearer token (no refresh - API clients manage their own tokens)
	if credentials and credentials.credentials:
		return _lookup_user_by_token(credentials.credentials, conn, require_active=True)

	# 2. Cookie-based auth (UI routes only) - refresh sliding window
	path = request.url.path
	if not _allow_cookie_auth_for_path(path):
		return None

	token = request.cookies.get(_AUTH_COOKIE)
	if token:
		return _lookup_user_by_token(token, conn, require_active=True, refresh=True)

	return None


def get_current_user(
	request: Request,
	credentials: HTTPAuthorizationCredentials | None = Depends(_security),
	conn: sqlite3.Connection = Depends(get_conn),
) -> sqlite3.Row:
	"""FastAPI dependency that enforces authentication.

	Cookie-based auth extends the sliding-window session expiry on each request.
	"""
	# Prefer explicit bearer tokens (no refresh - API clients manage their own tokens)
	if credentials and credentials.credentials:
		user = _lookup_user_by_token(credentials.credentials, conn, require_active=False)
		if user:
			if not user["is_active"]:
				raise HTTPException(status_code=403, detail="Account disabled")
			_enforce_password_change(request, user)
			return user
		raise HTTPException(status_code=401, detail="Invalid or expired token")

	# Allow cookie-based auth on UI routes - refresh sliding window
	path = request.url.path
	if _allow_cookie_auth_for_path(path):
		token = request.cookies.get(_AUTH_COOKIE)
		if token:
			user = _lookup_user_by_token(token, conn, require_active=False, refresh=True)
			if user:
				if not user["is_active"]:
					raise HTTPException(status_code=403, detail="Account disabled")
				_enforce_password_change(request, user)
				return user

	raise HTTPException(status_code=401, detail="Not authenticated")


def get_session_token(
	request: Request,
	credentials: HTTPAuthorizationCredentials | None = Depends(_security),
) -> str:
	"""FastAPI dependency returning the token the request authenticates with, or an empty string."""
	if credentials and credentials.credentials:
		return credentials.credentials
	return request.cookies.get(_AUTH_COOKIE, "")


def require_admin(user_row: sqlite3.Row = Depends(get_current_user)) -> sqlite3.Row:
	"""FastAPI dependency that enforces admin privileges."""
	if not coerce_db_bool(user_row["is_admin"]):
		raise HTTPException(status_code=403, detail="Admin privileges required")
	return user_row


def require_admin_without_connection(
	request: Request,
	credentials: HTTPAuthorizationCredentials | None = Depends(_security),
) -> sqlite3.Row:
	"""Admin check that keeps no connection and no shared restore guard after it returns.

	For the restore endpoint, which must take the exclusive restore guard itself.
	"""
	with request_connection(request) as conn:
		return require_admin(get_current_user(request, credentials, conn))


# ---------------------------------------------------------------------------
# Private Auth Helpers
# ---------------------------------------------------------------------------


def _sanitize_log_username(raw: str) -> str:
	"""Strip control characters and truncate for safe log output."""
	cleaned = "".join(ch for ch in raw if not unicodedata.category(ch).startswith("C"))
	return cleaned[:128]


def _enforce_ip_lockout(conn: sqlite3.Connection, client_ip: str, username: str | None = None) -> None:
	"""Raise HTTP 429 if the IP or username+IP pair is currently locked out."""
	is_locked, seconds_remaining = is_ip_locked(conn, client_ip, username)
	if is_locked:
		_log.info("LOGIN_LOCKED ip=%s remaining=%ds", client_ip, seconds_remaining)
		raise HTTPException(
			status_code=429,
			detail=f"Too many login attempts. Please wait {max(1, seconds_remaining)} seconds.",
			headers={"Retry-After": str(seconds_remaining)},
		)


def _record_failed_and_raise(
	conn: sqlite3.Connection,
	client_ip: str,
	log_username: str,
	username: str | None = None,
	detail: str = "Invalid username or password",
	status_code: int = 401,
) -> None:
	"""Record a failed login attempt, log the result, and raise HTTPException."""
	record_failed_login(conn, client_ip, username)
	is_now_locked, lockout_secs = is_ip_locked(conn, client_ip, username)
	if is_now_locked:
		_log.warning(
			"LOGIN_FAILED ip=%s username=%s locked_for=%ds",
			client_ip,
			log_username,
			lockout_secs,
		)
		raise HTTPException(
			status_code=429,
			detail=f"Too many login attempts. Please wait {max(1, lockout_secs)} seconds.",
			headers={"Retry-After": str(lockout_secs)},
		)
	_log.warning("LOGIN_FAILED ip=%s username=%s", client_ip, log_username)
	raise HTTPException(status_code=status_code, detail=detail)


def _is_otp_setup_pending(user: sqlite3.Row) -> bool:
	"""Return True if OTP setup is pending (secret set but not confirmed)."""
	return coerce_db_bool(user["otp_secret"]) and not coerce_db_bool(user["otp_enabled"])


def _is_passkey_setup_pending(user: sqlite3.Row) -> bool:
	"""Return True if passkey setup is pending (admin enabled but user hasn't registered)."""
	return coerce_db_bool(user["passkey_pending"]) and not coerce_db_bool(user["passkey_enabled"])


def _require_otp_setup_pending(user: sqlite3.Row) -> str:
	"""Validate OTP setup state and return decrypted plaintext secret.

	Raises HTTPException for invalid states:
	- 400 if setup not initiated
	- 400 if OTP is already enabled
	- 500 if secret cannot be decrypted

	Returns the decrypted OTP secret.
	"""
	if not user["otp_secret"]:
		raise HTTPException(status_code=400, detail="OTP setup not initiated")
	if coerce_db_bool(user["otp_enabled"]):
		raise HTTPException(status_code=400, detail="OTP is already enabled")
	plaintext_secret = decrypt_otp_secret(user["otp_secret"])
	if not plaintext_secret:
		raise HTTPException(status_code=500, detail="Unable to decrypt OTP secret")
	return plaintext_secret


def _build_login_response_data(
	token: str,
	expires_at: datetime,
	user: sqlite3.Row,
	client_ip: str,
	log_username: str,
	*,
	include_otp_pending: bool = False,
) -> dict:
	"""Build the standard post-login response payload with optional pending flags.

	Logs LOGIN_PASSKEY_SETUP_PENDING if passkey setup is pending.
	Logs LOGIN_OTP_SETUP_PENDING if OTP setup is pending (when include_otp_pending=True).
	"""
	data: dict = {
		"token": token,
		"expires_at": expires_at,
		"token_type": "Bearer",
	}
	if coerce_db_bool(user["must_change_password"]):
		_log.info("LOGIN_MUST_CHANGE_PASSWORD ip=%s username=%s", client_ip, log_username)
		data["must_change_password"] = True
	if include_otp_pending and _is_otp_setup_pending(user):
		_log.info("LOGIN_OTP_SETUP_PENDING ip=%s username=%s", client_ip, log_username)
		data["otp_setup_pending"] = True
	if _is_passkey_setup_pending(user):
		_log.info("LOGIN_PASSKEY_SETUP_PENDING ip=%s username=%s", client_ip, log_username)
		data["passkey_setup_pending"] = True
	return data


def _issue_session(
	conn: sqlite3.Connection,
	request: Request,
	response: Response,
	user: sqlite3.Row,
	client_ip: str,
) -> tuple[str, datetime]:
	"""Create auth token, set session cookie, update last_login.

	*user* is the row the credentials were checked against; 401 if the account changed since.

	Returns (token, expires_at).
	"""
	is_https = _enforce_https_transport(conn, request, context="session issuance")
	now = datetime.now(UTC)
	token = new_token()
	expires_at, max_expires_at = generate_token_expiry(now=now)
	with transaction(conn, immediate=not conn.in_transaction):
		if not is_account_unchanged(conn, user):
			raise HTTPException(status_code=401, detail=_ACCOUNT_CHANGED)
		create_auth_token(conn, user["id"], token, expires_at, max_expires_at)
		update_last_login(conn, user["id"], client_ip)
	# Cookie max_age uses max_expires_at (24h) since the DB is the authority for
	# sliding-window expiry. This prevents the browser from deleting the cookie
	# before the session could be extended by user activity.
	max_age = max(0, int((max_expires_at - now).total_seconds()))
	response.set_cookie(
		key=_AUTH_COOKIE,
		value=token,
		httponly=True,
		secure=is_https,
		samesite="lax",  # Allow cross-site navigation for passkey/WebAuthn flows
		max_age=max_age,
		path="/",
	)
	return token, expires_at


# ---------------------------------------------------------------------------
# Auth Endpoints
# ---------------------------------------------------------------------------


@router.post("/login", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def login(
	request: Request,
	response: Response,
	payload: LoginRequest,
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Authenticate a user and return a bearer token."""
	client_ip = _get_client_ip(request)
	log_username = _sanitize_log_username(payload.username)

	_enforce_ip_lockout(conn, client_ip, payload.username)

	user = get_user_by_username(conn, payload.username)

	# Always verify password hash to prevent timing attacks.
	# Use dummy hash if user doesn't exist to maintain constant time.
	password_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
	password_valid = verify_password(payload.password, password_hash)

	# Include is_active in the generic failure path to prevent timing oracle:
	# an attacker must not be able to distinguish "wrong password" from
	# "correct password, account disabled" via HTTP status codes.
	if not user or not password_valid or not coerce_db_bool(user["is_active"]):
		_record_failed_and_raise(conn, client_ip, log_username, payload.username)

	# NOTE: login attempts are intentionally NOT cleared here. Clearing them
	# after only the password factor would let an attacker who knows the
	# password reset the MFA brute-force counter at will by re-running the
	# password step between OTP guesses. The counter is cleared once
	# authentication is fully complete (below, and in the MFA success path).

	# Check if OTP is fully enabled -> require MFA
	if coerce_db_bool(user["otp_enabled"]):
		mfa_token = _store_mfa_challenge(user["id"], user["username"], client_ip, password_hash)
		_log.info("LOGIN_MFA_REQUIRED ip=%s username=%s", client_ip, log_username)
		return ok_response(
			data={
				"mfa_required": True,
				"mfa_token": mfa_token,
			}
		)

	with transaction(conn, immediate=True):
		# 2FA may have been enabled while the password was being hashed.
		current = get_user_by_id(conn, user["id"])
		if current is None or coerce_db_bool(current["otp_enabled"]):
			raise HTTPException(status_code=401, detail=_ACCOUNT_CHANGED)
		token, expires_at = _issue_session(conn, request, response, user, client_ip)
	clear_login_attempts(conn, client_ip, payload.username)

	_log.info("LOGIN_SUCCESS ip=%s username=%s", client_ip, log_username)
	data = _build_login_response_data(token, expires_at, user, client_ip, log_username, include_otp_pending=True)

	return ok_response(data=data)


@router.post("/mfa/verify", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def verify_mfa(
	request: Request,
	response: Response,
	payload: MFAVerifyRequest,
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Complete MFA verification and issue an auth token."""
	client_ip = _get_client_ip(request)
	log_username = _sanitize_log_username(payload.username)

	_enforce_ip_lockout(conn, client_ip, payload.username)

	challenge = _consume_mfa_challenge(payload.mfa_token, payload.username, client_ip)
	if challenge is None:
		record_failed_login(conn, client_ip, payload.username)
		_log.warning("LOGIN_MFA_CHALLENGE_INVALID ip=%s username=%s", client_ip, log_username)
		is_now_locked, lockout_secs = is_ip_locked(conn, client_ip, payload.username)
		if is_now_locked:
			raise HTTPException(
				status_code=429,
				detail=f"Too many login attempts. Please wait {max(1, lockout_secs)} seconds.",
				headers={"Retry-After": str(lockout_secs)},
			)
		raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge")

	challenge_user_id, verified_hash = challenge
	user = get_user_by_username(conn, payload.username)
	if not user or int(user["id"]) != int(challenge_user_id):
		record_failed_login(conn, client_ip, payload.username)
		_log.warning("LOGIN_MFA_CHALLENGE_MISMATCH ip=%s username=%s", client_ip, log_username)
		is_now_locked, lockout_secs = is_ip_locked(conn, client_ip, payload.username)
		if is_now_locked:
			raise HTTPException(
				status_code=429,
				detail=f"Too many login attempts. Please wait {max(1, lockout_secs)} seconds.",
				headers={"Retry-After": str(lockout_secs)},
			)
		raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge")

	if not coerce_db_bool(user["is_active"]):
		_log.info("LOGIN_INACTIVE ip=%s username=%s", client_ip, log_username)
		raise HTTPException(status_code=403, detail="Account disabled")

	# Checked before any second factor is consumed; a reset also turns OTP off.
	if not hmac.compare_digest(verified_hash.encode(), user["password_hash"].encode()):
		_log.warning("LOGIN_MFA_PASSWORD_CHANGED ip=%s username=%s", client_ip, log_username)
		raise HTTPException(status_code=401, detail=_ACCOUNT_CHANGED)

	if not coerce_db_bool(user["otp_enabled"]):
		_log.error("MFA_MISCONFIG otp_enabled=False for challenged user_id=%s username=%s", user["id"], log_username)
		raise HTTPException(status_code=500, detail="MFA configuration error")

	if not user["otp_secret"]:
		_log.error("LOGIN_MFA_MISCONFIG user_id=%s username=%s", user["id"], log_username)
		raise HTTPException(status_code=500, detail="OTP is enabled but no secret is configured")

	# Decrypt OTP secret for verification (stored encrypted at rest)
	raw_secret = decrypt_otp_secret(user["otp_secret"])
	if raw_secret:
		otp_step = auth_toolkit.verify(raw_secret, payload.code)
		# A code is single-use: only a step newer than the last accepted one passes.
		otp_valid = otp_step is not None and consume_otp_step(conn, user["id"], otp_step)
	else:
		# Decryption failure indicates key rotation, corruption, or migration error;
		# verify() does the same work for an unusable secret, so timing stays flat.
		auth_toolkit.verify("", payload.code)
		otp_valid = False
		_log.error("OTP_DECRYPT_FAILED user_id=%s", user["id"])

	used_recovery = False

	if not otp_valid:
		previous_recovery_json = user["otp_recovery_codes"]
		recovery_ok, updated_recovery_json = use_recovery_code(
			payload.code,
			previous_recovery_json,
			get_config().secret_key,
		)
		if recovery_ok:
			if not update_user_recovery_codes_if_current(
				conn,
				user["id"],
				previous_codes=previous_recovery_json,
				new_codes=updated_recovery_json,
			):
				_record_failed_and_raise(conn, client_ip, log_username, payload.username, detail="Invalid MFA code")
			used_recovery = True
			_log.warning(
				"LOGIN_MFA_RECOVERY_USED ip=%s username=%s",
				client_ip,
				log_username,
			)
		else:
			_record_failed_and_raise(conn, client_ip, log_username, payload.username, detail="Invalid MFA code")

	clear_login_attempts(conn, client_ip, payload.username)

	token, expires_at = _issue_session(conn, request, response, user, client_ip)

	if used_recovery:
		_log.info("LOGIN_SUCCESS ip=%s username=%s mfa=recovery", client_ip, log_username)
	else:
		_log.info("LOGIN_SUCCESS ip=%s username=%s mfa=totp", client_ip, log_username)

	data = _build_login_response_data(token, expires_at, user, client_ip, log_username, include_otp_pending=False)

	return ok_response(data=data)


@router.post("/logout", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def logout(
	request: Request,
	response: Response,
	user: sqlite3.Row | None = Depends(get_current_user_optional),
	credentials: HTTPAuthorizationCredentials | None = Depends(_security),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Logout and invalidate the current token."""
	token = None

	token = credentials.credentials if credentials and credentials.credentials else request.cookies.get(_AUTH_COOKIE)

	if token:
		delete_auth_token(conn, token)

	try:
		log_ip = _get_client_ip(request)
	except HTTPException:
		log_ip = "unknown"

	if user:
		_log.info("LOGOUT ip=%s username=%s", log_ip, user["username"])
	else:
		_log.info("LOGOUT_ANON ip=%s", log_ip)

	response.delete_cookie(key=_AUTH_COOKIE, path="/")
	response.delete_cookie(key=_CSRF_COOKIE, path="/")
	return ok_response(message="Logged out")


@router.get("/me")
def get_current_user_info(user: sqlite3.Row = Depends(get_current_user)):
	"""Get the current authenticated user's info."""
	data = {
		"id": user["id"],
		"username": user["username"],
		"is_admin": coerce_db_bool(user["is_admin"]),
		"is_active": coerce_db_bool(user["is_active"]),
		"otp_enabled": coerce_db_bool(user["otp_enabled"]),
		"otp_setup_pending": _is_otp_setup_pending(user),
		"passkey_enabled": coerce_db_bool(user["passkey_enabled"]),
		"passkey_setup_pending": _is_passkey_setup_pending(user),
	}
	return ok_response(data=data)


@router.get("/me/otp/setup", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def get_otp_setup_info(user: sqlite3.Row = Depends(get_current_user)):
	"""Get OTP provisioning info for the current user (only if setup is pending).

	NOTE: sync – FastAPI threadpools this handler. QR rendering + PIL PNG
	encoding are CPU-intensive (image generation). Intentionally sync so the
	threadpool absorbs the CPU cost without blocking the event loop.
	"""
	plaintext_secret = _require_otp_setup_pending(user)

	try:
		provisioning_uri = auth_toolkit.provisioning_uri(plaintext_secret, user["username"], issuer=_OTP_ISSUER)
	except ValueError:
		# A stored secret that is not Base32 cannot be provisioned; the user needs a new setup.
		_log.error("OTP secret of user id %s is not valid Base32; setup URI refused", user["id"])
		raise HTTPException(status_code=409, detail="OTP secret is invalid; reset OTP for this user and set it up again") from None

	# SECURITY: provisioning_uri contains the OTP secret and must be treated as
	# secret. It is returned only to the authenticated user during pending setup.
	qr_code_data_url = auth_toolkit.qr_data_url(provisioning_uri)

	return ok_response(
		data={
			"provisioning_uri": provisioning_uri,
			"qr_code_data_url": qr_code_data_url,
		}
	)


def complete_otp_confirmation(
	conn: sqlite3.Connection,
	request: Request,
	response: Response,
	user: sqlite3.Row,
) -> str:
	"""Enable OTP for *user* (the authenticated caller) and return a recovery download token.

	Shared by both self-service confirm endpoints. Raises 409 when a parallel
	confirm already enabled OTP.
	"""
	recovery_codes, serialized_codes = issue_recovery_codes(get_config().secret_key)
	client_ip = _get_client_ip(request)
	# Gaining a second factor must invalidate every session that predates it, or
	# a token stolen before MFA was enabled would keep bypassing it. The caller
	# still needs an authenticated session for the recovery-code download that
	# follows, so revoke-and-reissue happens in one transaction.
	with transaction(conn, immediate=True):
		if not confirm_user_otp(conn, user["id"], serialized_codes):
			# Lost the race against a parallel confirm: keep sessions and recovery codes
			raise HTTPException(status_code=409, detail="OTP is already enabled")
		delete_user_tokens(conn, user["id"])
		_issue_session(conn, request, response, user, client_ip)

	_log.info("USER_OTP_SELF_CONFIRMED user_id=%d username=%s sessions_revoked=1", user["id"], user["username"])
	return store_recovery_download(user["id"], user["username"], recovery_codes)


@router.post("/me/otp/confirm", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def confirm_my_otp_setup(
	request: Request,
	response: Response,
	payload: OTPConfirmRequest,
	conn: sqlite3.Connection = Depends(get_conn),
	user: sqlite3.Row = Depends(get_current_user),
):
	"""Confirm OTP setup for the current user."""
	plaintext_secret = _require_otp_setup_pending(user)

	otp_step = auth_toolkit.verify(plaintext_secret, payload.code)
	if otp_step is None or not consume_otp_step(conn, user["id"], otp_step):
		raise HTTPException(status_code=401, detail="Invalid OTP code")

	recovery_download_token = complete_otp_confirmation(conn, request, response, user)
	# SECURITY: Do not return plaintext recovery codes in JSON - they should only
	# be accessed via the secure ZIP download endpoint to prevent logging/caching
	return ok_response(
		data={
			"otp_enabled": True,
			"recovery_download_token": recovery_download_token,
		}
	)


@router.post("/me/otp/recovery-codes/zip", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def download_my_recovery_codes_zip(
	payload: RecoveryDownloadRequest,
	user: sqlite3.Row = Depends(get_current_user),
):
	"""Create a ZIP containing current recovery codes (no encryption)."""
	token = payload.token
	if not token:
		raise HTTPException(status_code=400, detail="Download token is required")

	resolved = _consume_recovery_download(token, int(user["id"]))
	if not resolved:
		raise HTTPException(status_code=400, detail="Download token invalid or expired")
	username, codes = resolved

	safe_username = re.sub(r"[^A-Za-z0-9_-]", "_", username) or "user"
	text_name = f"wirebuddy-recovery-codes-{safe_username}.txt"
	zip_name = f"wirebuddy-recovery-codes-{safe_username}.zip"
	content = f"WireBuddy Recovery Codes for {safe_username}\n\n" + "\n".join(codes) + "\n"

	buf = io.BytesIO()
	with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
		zf.writestr(text_name, content)

	headers = {
		"Content-Disposition": f'attachment; filename="{zip_name}"',
		"Cache-Control": "no-store",
	}
	return Response(content=buf.getvalue(), media_type="application/zip", headers=headers)
