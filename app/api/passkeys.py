#!/usr/bin/env python3
#
# app/api/passkeys.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Passkey (WebAuthn) API routes for registration and authentication."""

from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, NoReturn
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from gillbates_auth_toolkit import (
	LOOPBACK_HOSTS,
	PasskeyError,
	PasskeyLimitError,
	RelyingParty,
	parse_transports,
	serialize_transports,
)
from gillbates_auth_toolkit.passkeys import (
	client_data_challenge,
	credential_id_of,
	verify_authentication,
	verify_registration,
)
from pydantic import BaseModel, Field

from ..db.sqlite_auth import (
	clear_login_attempts,
	delete_user_tokens,
	get_user_by_token,
	is_ip_locked,
	record_failed_login,
)
from ..db.sqlite_passkeys import (
	any_passkeys_exist,
	count_user_passkeys,
	create_passkey,
	delete_passkey,
	get_credential_ids_for_user,
	get_passkey_by_credential_id,
	get_passkeys_for_user,
	update_passkey_sign_count,
)
from ..db.sqlite_runtime import transaction
from ..db.sqlite_users import (
	clear_passkey_onboarding,
	disable_user_passkeys,
	get_user_by_id,
	get_user_by_username,
	is_account_unchanged,
	set_passkey_pending,
	update_user_auth_method,
)
from ..utils.config import get_config
from ..utils.deps import get_conn
from ..utils.passkeys import (
	MAX_PASSKEYS_PER_USER,
	InvalidChallengeError,
	consume_authentication_challenge,
	consume_registration_challenge,
	get_authentication_options,
	get_registration_options,
)
from ..utils.rate_limit import RATE_LIMIT_AUTH, rate_limit
from .auth import _get_client_ip, _is_https, _issue_session, get_current_user, get_session_token, require_admin
from .response import ok_response
from .users import _get_user_or_404

_log = logging.getLogger(__name__)

router = APIRouter(tags=["passkeys"])


def _is_local_dev_host(hostname: str) -> bool:
	"""Return True for local-development hostnames/IPs."""
	host = (hostname or "").strip().lower().strip("[]")
	return host in LOOPBACK_HOSTS


def _get_rp_id(request: Request) -> str:
	"""Get the RP ID from configuration, falling back to the host of the request origin."""
	if rp_id_override := os.environ.get("PASSKEY_RP_ID"):
		return rp_id_override
	if (origin_host := get_config().public_origin_hostname) is not None:
		return origin_host
	return (urlsplit(_get_origin(request)).hostname or "").rstrip(".")


def _get_origin(request: Request) -> str:
	"""Get the configured public origin, falling back to an HTTPS or loopback request's own origin."""
	public_origin = get_config().public_origin
	if public_origin:
		return public_origin.rstrip("/")
	scheme = "https" if _is_https(request) else "http"
	hostname = (request.url.hostname or "").rstrip(".").lower()
	if not hostname or (scheme != "https" and not _is_local_dev_host(hostname)):
		raise HTTPException(
			status_code=400,
			detail="Passkeys require HTTPS. Open WireBuddy over HTTPS or set the public URL.",
		)
	port = request.url.port
	if port == (443 if scheme == "https" else 80):
		port = None
	netloc = f"[{hostname}]" if ":" in hostname else hostname
	return f"{scheme}://{netloc}" if port is None else f"{scheme}://{netloc}:{port}"


def _get_relying_party(request: Request) -> RelyingParty:
	"""Build the Relying Party every ceremony is bound to, or fail with HTTP 500 when it is unusable."""
	rp_id = _get_rp_id(request)
	origin = _get_origin(request)
	try:
		return RelyingParty(rp_id=rp_id, origin=origin, name="WireBuddy")
	except PasskeyError as exc:
		_log.error("PASSKEY_RELYING_PARTY invalid rp_id=%r origin=%r: %s", rp_id, origin, exc)
		raise HTTPException(
			status_code=500,
			detail="Passkeys need a domain name and its HTTPS origin: open WireBuddy under its domain name or set the public URL",
		) from exc


def _secret_key() -> str:
	"""Return the master secret the user-handle key derives from."""
	secret = get_config().secret_key
	if not secret:
		raise HTTPException(status_code=500, detail="WIREBUDDY_SECRET_KEY is not configured")
	return secret


def _check_ip_lockout(conn: sqlite3.Connection, client_ip: str) -> None:
	"""Raise HTTP 429 when an IP is currently locked out."""
	is_locked, seconds_remaining = is_ip_locked(conn, client_ip)
	if is_locked:
		raise HTTPException(
			status_code=429,
			detail="Too many failed attempts. Please try again later.",
			headers={"Retry-After": str(seconds_remaining)},
		)


def _auth_fail(
	conn: sqlite3.Connection,
	client_ip: str,
	status_code: int,
	detail: str,
	log_msg: str,
) -> NoReturn:
	"""Record a failed login attempt and raise an HTTP error.

	Centralises the record_failed_login + HTTPException pattern used
	throughout passkey_login_finish so that the call can never be omitted.
	"""
	_log.warning("%s", log_msg)
	record_failed_login(conn, client_ip)
	raise HTTPException(status_code=status_code, detail=detail)


def _serialize_passkey_row(row: sqlite3.Row) -> dict[str, Any]:
	"""Convert passkey row to response payload."""
	return {
		"id": row["id"],
		"device_name": row["device_name"],
		"created_at": row["created_at"],
		"transports": list(parse_transports(row["transports"])) or None,
	}


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class PasskeyRegisterFinishRequest(BaseModel):
	"""Request body for completing passkey registration."""

	credential: dict[str, Any] = Field(..., description="WebAuthn credential response")
	device_name: str | None = Field(None, max_length=100, description="User-friendly device name")


class PasskeyLoginStartRequest(BaseModel):
	"""Optional request body for starting passkey login."""

	username: str | None = Field(None, max_length=64, description="Username (optional for discoverable credentials)")


class PasskeyLoginFinishRequest(BaseModel):
	"""Request body for completing passkey login."""

	credential: dict[str, Any] = Field(..., description="WebAuthn credential response")


# ---------------------------------------------------------------------------
# Registration Endpoints
# ---------------------------------------------------------------------------


@router.post("/register/start", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def passkey_register_start(
	request: Request,
	user: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Start passkey registration for the current user.

	Returns PublicKeyCredentialCreationOptions for navigator.credentials.create()
	"""
	relying_party = _get_relying_party(request)
	secret_key = _secret_key()

	# Get existing credential IDs to exclude (prevent re-registration)
	existing_creds = get_credential_ids_for_user(conn, user["id"])

	try:
		options = get_registration_options(
			conn=conn,
			relying_party=relying_party,
			secret_key=secret_key,
			user_id=user["id"],
			username=user["username"],
			existing_credential_ids=existing_creds,
		)
	except PasskeyLimitError:
		raise HTTPException(
			status_code=400,
			detail=f"Maximum of {MAX_PASSKEYS_PER_USER} passkeys per user. Delete unused passkeys before registering new ones.",
		) from None
	except PasskeyError as exc:
		_log.error("PASSKEY_REGISTER_START options failed user_id=%s: %s", user["id"], exc)
		raise HTTPException(status_code=500, detail="Passkey registration could not be started") from exc

	_log.info(
		"PASSKEY_REGISTER_START user_id=%s username=%s",
		user["id"],
		user["username"],
	)

	return ok_response(data=options)


@router.post("/register/finish", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def passkey_register_finish(
	request: Request,
	payload: PasskeyRegisterFinishRequest,
	user: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
	session_token: str = Depends(get_session_token),
):
	"""Complete passkey registration.

	Verifies the WebAuthn response and stores the credential.
	"""
	relying_party = _get_relying_party(request)

	# Extract challenge from credential response
	try:
		challenge = client_data_challenge(payload.credential)
	except PasskeyError as e:
		_log.warning("PASSKEY_REGISTER_FINISH invalid clientDataJSON: %s", e)
		raise HTTPException(status_code=400, detail="Invalid credential response") from None

	# Verify challenge and get bound user info
	try:
		bound_user_id, _bound_username = consume_registration_challenge(conn, challenge)
	except InvalidChallengeError as e:
		_log.warning(
			"PASSKEY_REGISTER_FINISH invalid/expired challenge user_id=%s: %s",
			user["id"],
			e,
		)
		raise HTTPException(status_code=400, detail="Invalid or expired registration challenge")

	if bound_user_id != user["id"]:
		_log.warning(
			"PASSKEY_REGISTER_FINISH user mismatch challenge_user=%s actual_user=%s",
			bound_user_id,
			user["id"],
		)
		raise HTTPException(status_code=400, detail="Challenge was not issued for this user")

	try:
		result = verify_registration(relying_party, payload.credential, expected_challenge=challenge)
	except PasskeyError as e:
		_log.warning(
			"PASSKEY_REGISTER_FINISH verification failed user_id=%s error=%s",
			user["id"],
			e,
		)
		raise HTTPException(status_code=400, detail="Passkey registration verification failed") from None

	# Store the credential
	with transaction(conn, immediate=True):
		# The session may have been revoked (logout, 2FA enabled) since authentication.
		if get_user_by_token(conn, session_token) is None or not is_account_unchanged(conn, user):
			raise HTTPException(status_code=401, detail="Account changed during registration; please sign in again")
		# Re-check under the write lock: /register/start only limits who may begin.
		if count_user_passkeys(conn, user["id"]) >= MAX_PASSKEYS_PER_USER:
			raise HTTPException(
				status_code=400,
				detail=f"Maximum of {MAX_PASSKEYS_PER_USER} passkeys per user. Delete unused passkeys before registering new ones.",
			)
		try:
			passkey_id = create_passkey(
				conn=conn,
				user_id=user["id"],
				credential_id=result.credential_id,
				public_key=result.public_key,
				sign_count=result.sign_count,
				device_name=payload.device_name,
				transports=serialize_transports(result.transports),
			)
		except ValueError as e:
			_log.warning("PASSKEY_REGISTER_FINISH rejected user_id=%s: %s", user["id"], e)
			raise HTTPException(status_code=409, detail="This passkey is already registered") from None

		# Complete onboarding if passkey_pending was set (admin-initiated setup)
		if user["passkey_pending"]:
			clear_passkey_onboarding(conn, user["id"])
			_log.info("PASSKEY_ONBOARDING_COMPLETE user_id=%s", user["id"])
		else:
			# User-initiated registration: enable passkeys, keep MFA auth mode if OTP is enabled.
			auth_method = "password_mfa" if user["otp_enabled"] else "passkey"
			if not update_user_auth_method(conn, user["id"], auth_method, passkey_enabled=True):
				raise HTTPException(status_code=500, detail="Failed to update user authentication method")

	_log.info(
		"PASSKEY_REGISTER_FINISH success user_id=%s passkey_id=%s device=%s",
		user["id"],
		passkey_id,
		payload.device_name or "unnamed",
	)

	return ok_response(
		message="Passkey registered successfully",
		data={"passkey_id": passkey_id},
	)


# ---------------------------------------------------------------------------
# Login Endpoints
# ---------------------------------------------------------------------------


@router.post("/login/start", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def passkey_login_start(
	request: Request,
	payload: PasskeyLoginStartRequest | None = None,
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Start passkey authentication.

	Can be called with or without a username:
	- With username: Returns options with allowCredentials for that user's passkeys
	- Without username: Returns options for discoverable credential (usernameless) flow

	Returns PublicKeyCredentialRequestOptions for navigator.credentials.get()
	"""
	client_ip = _get_client_ip(request)

	_check_ip_lockout(conn, client_ip)

	relying_party = _get_relying_party(request)
	user_id = None

	if payload and payload.username:
		# Username provided - look up the user only to bind the challenge
		# server-side (used later to cross-check the credential at /finish).
		# Deliberately NOT passed as credential_ids below: doing so would set
		# allowCredentials in the returned WebAuthn options, which lets a
		# caller distinguish "active account with passkeys" from everything
		# else by response shape alone. Always return discoverable-credential
		# options so the response is identical either way.
		user = get_user_by_username(conn, payload.username)
		if user and user["is_active"]:
			ids = get_credential_ids_for_user(conn, user["id"])
			if ids:
				user_id = user["id"]
		else:
			_log.debug("PASSKEY_LOGIN_START unknown/inactive user=%r", payload.username)

	options = get_authentication_options(conn=conn, relying_party=relying_party, user_id=user_id)

	_log.debug("PASSKEY_LOGIN_START rp_id=%s user_id=%s", relying_party.rp_id, user_id)

	return ok_response(data=options)


@router.post("/login/finish", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def passkey_login_finish(
	request: Request,
	response: Response,
	payload: PasskeyLoginFinishRequest,
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Complete passkey authentication.

	Verifies the WebAuthn response, creates a session, and sets auth cookie.
	"""
	client_ip = _get_client_ip(request)
	relying_party = _get_relying_party(request)

	_check_ip_lockout(conn, client_ip)

	# Extract credential ID and challenge from response
	try:
		credential_id = credential_id_of(payload.credential)
		challenge = client_data_challenge(payload.credential)
	except PasskeyError as e:
		_auth_fail(conn, client_ip, 400, "Invalid credential response", f"PASSKEY_LOGIN_FINISH invalid clientDataJSON: {e}")

	# Consume challenge (validates it existed and hasn't expired)
	try:
		challenge_result = consume_authentication_challenge(conn, challenge)
		challenge_user_id = challenge_result.user_id  # None is valid for discoverable credentials
	except InvalidChallengeError as e:
		_auth_fail(conn, client_ip, 400, "Invalid or expired authentication challenge", f"PASSKEY_LOGIN_FINISH invalid challenge: {e} ip={client_ip}")

	# Look up the credential by ID to find the user
	passkey_row = get_passkey_by_credential_id(conn, credential_id)
	if not passkey_row:
		_auth_fail(conn, client_ip, 401, "Invalid passkey", f"PASSKEY_LOGIN_FINISH unknown credential_id ip={client_ip}")

	user_id = passkey_row["user_id"]
	username = passkey_row["username"]
	user = get_user_by_id(conn, user_id)

	# If challenge was bound to a user, verify it matches
	if challenge_user_id is not None and challenge_user_id != user_id:
		_auth_fail(
			conn,
			client_ip,
			401,
			"Invalid passkey",
			f"PASSKEY_LOGIN_FINISH user mismatch challenge_user={challenge_user_id} credential_user={user_id} ip={client_ip}",
		)

	if not passkey_row["is_active"]:
		_auth_fail(conn, client_ip, 403, "Account disabled", f"PASSKEY_LOGIN_FINISH inactive user={username} ip={client_ip}")

	if not passkey_row["passkey_enabled"]:
		_auth_fail(
			conn,
			client_ip,
			401,
			"Passkey authentication not enabled for this account",
			f"PASSKEY_LOGIN_FINISH passkey disabled for user={username} ip={client_ip}",
		)

	# Verify the authentication response
	try:
		result = verify_authentication(
			relying_party,
			payload.credential,
			expected_challenge=challenge,
			public_key=bytes(passkey_row["public_key"]),
			sign_count=passkey_row["sign_count"],
		)
	except PasskeyError as e:
		_auth_fail(
			conn,
			client_ip,
			401,
			"Passkey verification failed",
			f"PASSKEY_LOGIN_FINISH verification failed user={username} ip={client_ip} error={e}",
		)

	# Commit sign-count update, session token creation, and last-login in a
	# single transaction so a mid-flight crash cannot leave them partially applied.
	# _issue_session is shared with the password login, so both paths enforce the
	# same HTTPS policy and set the same cookie; if it rejects plaintext transport
	# the whole unit rolls back. transaction(), not ``with conn``: the latter opens
	# no transaction, so each helper's own transaction() would commit on its own.
	try:
		with transaction(conn, immediate=True):
			update_passkey_sign_count(conn, passkey_row["id"], result.new_sign_count)
			clear_login_attempts(conn, client_ip)
			_, expires_at = _issue_session(conn, request, response, user, client_ip)
	except ValueError as e:
		# Sign-count regression (possible cloned authenticator) or a vanished passkey.
		_auth_fail(conn, client_ip, 401, "Passkey verification failed", f"PASSKEY_LOGIN_FINISH counter rejected user={username} ip={client_ip}: {e}")

	_log.info("PASSKEY_LOGIN_SUCCESS ip=%s username=%s", client_ip, username)

	return ok_response(
		data={
			"expires_at": expires_at,
		}
	)


# ---------------------------------------------------------------------------
# Management Endpoints
# ---------------------------------------------------------------------------


@router.get("")
def list_passkeys(
	user: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""List all passkeys for the current user."""
	rows = get_passkeys_for_user(conn, user["id"])
	return ok_response(data=[_serialize_passkey_row(row) for row in rows])


@router.delete("/{passkey_id}")
def delete_passkey_endpoint(
	passkey_id: int,
	user: sqlite3.Row = Depends(get_current_user),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Delete a passkey belonging to the current user."""
	# Delete, re-count and flip the auth method in one transaction. Split across
	# separate statements, a failure or a concurrent delete could leave the user
	# with passkey_enabled=True and no passkey left to authenticate with.
	with transaction(conn, immediate=True):
		if not delete_passkey(conn, passkey_id, user["id"]):
			raise HTTPException(status_code=404, detail="Passkey not found")

		# Check if user has any remaining passkeys
		remaining = count_user_passkeys(conn, user["id"])
		if remaining == 0:
			# Disable passkey auth method
			auth_method = "password_mfa" if user["otp_enabled"] else "password"
			update_user_auth_method(conn, user["id"], auth_method, passkey_enabled=False)
			# Losing the last passkey changes which factors can reach this
			# account, so sessions established with it must not outlive it.
			delete_user_tokens(conn, user["id"])

	_log.info(
		"PASSKEY_DELETE user_id=%s passkey_id=%s remaining=%s",
		user["id"],
		passkey_id,
		remaining,
	)

	return ok_response(message="Passkey deleted")


@router.post("/reset/{user_id}", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def reset_user_passkeys(
	user_id: int,
	admin: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Admin endpoint: Reset all passkeys for a user."""
	target_user = _get_user_or_404(conn, user_id)

	# A reset is the response to a suspected compromise, so the credentials and
	# every session they authenticated go away together.
	with transaction(conn, immediate=True):
		deleted_count = disable_user_passkeys(conn, user_id)
		delete_user_tokens(conn, user_id)

	_log.warning(
		"PASSKEY_RESET_BY_ADMIN admin=%s target_user=%s deleted_count=%s sessions_revoked=1",
		admin["username"],
		target_user["username"],
		deleted_count,
	)

	return ok_response(
		message=f"Reset {deleted_count} passkey(s) for user",
		data={"deleted_count": deleted_count},
	)


@router.get("/user/{user_id}")
def list_user_passkeys_admin(
	user_id: int,
	_: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Admin endpoint: List passkeys for any user."""
	_get_user_or_404(conn, user_id)

	rows = get_passkeys_for_user(conn, user_id)
	return ok_response(data=[_serialize_passkey_row(row) for row in rows])


@router.get("/check")
def check_passkey_support(request: Request):
	"""Check if passkey login is available (returns RP ID for frontend)."""
	return ok_response(data={"rp_id": _get_relying_party(request).rp_id, "enabled": True})


@router.get("/available")
def check_passkeys_available(conn: sqlite3.Connection = Depends(get_conn)):
	"""Check if any passkeys are configured in the system (public endpoint)."""
	available = any_passkeys_exist(conn)
	return ok_response(data={"available": available})


# ---------------------------------------------------------------------------
# Admin Passkey Management
# ---------------------------------------------------------------------------


@router.post("/enable/{user_id}", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def enable_user_passkey(
	user_id: int,
	admin: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Admin endpoint: Enable passkey authentication for a user.

	Sets passkey_pending=1, user will be prompted to register passkey on next login.
	"""
	target_user = _get_user_or_404(conn, user_id)

	if target_user["passkey_enabled"]:
		return ok_response(message="Passkey already enabled for user")

	if not set_passkey_pending(conn, user_id, True):
		raise HTTPException(status_code=500, detail="Failed to enable passkey")

	_log.info(
		"PASSKEY_ENABLED_BY_ADMIN admin=%s target_user=%s",
		admin["username"],
		target_user["username"],
	)

	return ok_response(
		message="Passkey enabled. User will set up passkey on next login.",
		data={"passkey_pending": True},
	)


@router.post("/disable/{user_id}", dependencies=[Depends(rate_limit(RATE_LIMIT_AUTH))])
def disable_user_passkey(
	user_id: int,
	admin: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Admin endpoint: Disable passkey authentication for a user.

	Deletes all passkeys and resets passkey_enabled and passkey_pending.
	"""
	target_user = _get_user_or_404(conn, user_id)

	with transaction(conn, immediate=True):
		deleted_count = disable_user_passkeys(conn, user_id)
		delete_user_tokens(conn, user_id)

	_log.warning(
		"PASSKEY_DISABLED_BY_ADMIN admin=%s target_user=%s deleted_count=%d sessions_revoked=1",
		admin["username"],
		target_user["username"],
		deleted_count,
	)

	return ok_response(
		message="Passkey disabled for user",
		data={"deleted_count": deleted_count},
	)
