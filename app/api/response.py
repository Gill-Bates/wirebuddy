#!/usr/bin/env python3
#
# app/api/response.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Common API response helpers."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel


class OkResponse[T](BaseModel):
	"""Typed success envelope for FastAPI response_model declarations."""

	status: Literal["ok"] = "ok"
	message: str | None = None
	data: T | None = None


def ok_response(
	*,
	message: str | None = None,
	data: Any = None,
) -> dict[str, Any]:
	"""Build a typed success envelope.

	Returns a plain mapping so legacy handlers annotated as ``dict[...]`` and
	typed ``response_model=OkResponse[T]`` routes can both serialize cleanly.
	Prefer constructing ``OkResponse[T]`` directly when the concrete payload type
	is known at the call site.
	"""
	return OkResponse[Any](message=message, data=data).model_dump()
