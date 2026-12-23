#!/usr/bin/env python3
#
# app/api/access_settings.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Public URL and HTTPS-only authentication settings (admin only, applied at the next start)."""

from __future__ import annotations

import logging
import sqlite3
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..db.sqlite_runtime import transaction
from ..db.sqlite_settings import delete_setting, get_setting, set_setting
from ..utils.access_settings import (
	ACCESS_SETTING_KEYS,
	PUBLIC_ORIGIN_ENV,
	PUBLIC_ORIGIN_KEY,
	REQUIRE_HTTPS_AUTH_ENV,
	REQUIRE_HTTPS_AUTH_KEY,
	env_locks,
	normalize_origin,
	resolve_access_settings,
)
from ..utils.deps import get_conn
from ..utils.rate_limit import RATE_LIMIT_CRITICAL, rate_limit
from .auth import _is_https, require_admin
from .response import OkResponse, ok_response

_log = logging.getLogger(__name__)

router = APIRouter()


class PublicOriginState(BaseModel):
	"""Public URL as configured for the next start and as currently running."""

	value: str | None
	stored: str | None
	active: str | None
	locked: bool


class RequireHttpsState(BaseModel):
	"""HTTPS-only authentication as configured for the next start and as currently running."""

	value: bool
	active: bool
	locked: bool
	can_enable: bool


class AccessSettings(BaseModel):
	"""Both access settings and whether a restart is pending."""

	public_origin: PublicOriginState
	require_https_auth: RequireHttpsState
	restart_required: bool


class AccessSettingsPayload(BaseModel):
	"""Partial update; an omitted or null flag is left alone, an empty or null URL is cleared."""

	model_config = ConfigDict(extra="forbid")

	public_origin: str | None = Field(None, max_length=300)
	require_https_auth: bool | None = Field(None, strict=True)


def _state(request: Request, conn: sqlite3.Connection) -> AccessSettings:
	stored = {key: str(value) for key in ACCESS_SETTING_KEYS if (value := get_setting(conn, key)) is not None}
	origin, require_https = resolve_access_settings(stored)
	cfg = request.app.state.cfg
	return AccessSettings(
		public_origin=PublicOriginState(
			value=origin or None,
			stored=stored.get(PUBLIC_ORIGIN_KEY),
			active=cfg.public_origin or None,
			locked=env_locks(PUBLIC_ORIGIN_ENV),
		),
		require_https_auth=RequireHttpsState(
			value=require_https,
			active=cfg.require_https_auth,
			locked=env_locks(REQUIRE_HTTPS_AUTH_ENV),
			can_enable=_is_https(request),
		),
		restart_required=(origin, require_https) != (cfg.public_origin, cfg.require_https_auth),
	)


def _checked_origin(request: Request, raw: str) -> str:
	"""Normalize *raw* and require that the current request already uses it (lock-out protection)."""
	try:
		origin = normalize_origin(raw)
	except ValueError as exc:
		raise HTTPException(status_code=400, detail=f"Invalid public URL: {exc}") from exc
	try:
		browser_origin = normalize_origin(request.headers.get("origin", ""))
		host = urlsplit(f"//{request.headers.get('host', '')}").hostname
	except ValueError:
		browser_origin, host = "", None
	if origin != browser_origin:
		used = f"You are using {browser_origin}. " if browser_origin else ""
		raise HTTPException(status_code=400, detail=f"{used}Open WireBuddy under {origin} and save the public URL there.")
	if (host or "").rstrip(".") != (urlsplit(origin).hostname or ""):
		raise HTTPException(status_code=400, detail="The reverse proxy changes the Host header. Let it forward the original host and save again.")
	return origin


@router.get("/access", response_model=OkResponse[AccessSettings])
def get_access_settings(
	request: Request,
	_: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Return the access settings (admin only)."""
	return ok_response(data=_state(request, conn).model_dump())


@router.patch("/access", response_model=OkResponse[AccessSettings], dependencies=[Depends(rate_limit(RATE_LIMIT_CRITICAL))])
def update_access_settings(
	payload: AccessSettingsPayload,
	request: Request,
	user: sqlite3.Row = Depends(require_admin),
	conn: sqlite3.Connection = Depends(get_conn),
):
	"""Store the access settings (admin only); they apply at the next start."""
	changes: dict[str, str | None] = {}
	if "public_origin" in payload.model_fields_set:
		if env_locks(PUBLIC_ORIGIN_ENV):
			raise HTTPException(status_code=409, detail=f"The public URL is set by {PUBLIC_ORIGIN_ENV}")
		raw = (payload.public_origin or "").strip()
		changes[PUBLIC_ORIGIN_KEY] = _checked_origin(request, raw) if raw else None
	if payload.require_https_auth is not None:
		if env_locks(REQUIRE_HTTPS_AUTH_ENV):
			raise HTTPException(status_code=409, detail=f"This setting is set by {REQUIRE_HTTPS_AUTH_ENV}")
		if payload.require_https_auth and not _is_https(request):
			raise HTTPException(status_code=400, detail="Open WireBuddy over HTTPS before requiring HTTPS for authentication")
		changes[REQUIRE_HTTPS_AUTH_KEY] = "1" if payload.require_https_auth else "0"

	with transaction(conn, immediate=True):
		for key, value in changes.items():
			if value is None:
				delete_setting(conn, key)
			else:
				set_setting(conn, key, value)
	for key, value in changes.items():
		_log.warning(
			"SECURITY_SETTING_CHANGED key=%s value=%s user=%s ip=%s",
			key,
			value,
			user["username"],
			request.client.host if request.client else "unknown",
		)
	return ok_response(data=_state(request, conn).model_dump())
