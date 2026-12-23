#!/usr/bin/env python3
#
# app/models/__init__.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Pydantic models for WireBuddy."""

from .peers import (
	PeerConfig,
	PeerCreate,
	PeerPublic,
	PeerStats,
	PeerUpdate,
)
from .users import (
	LoginRequest,
	PasswordChangeRequest,
	UserCreate,
	UserPublic,
	UserUpdate,
)

__all__ = [
	"LoginRequest",
	"PasswordChangeRequest",
	"PeerConfig",
	"PeerCreate",
	"PeerPublic",
	"PeerStats",
	"PeerUpdate",
	"UserCreate",
	"UserPublic",
	"UserUpdate",
]
