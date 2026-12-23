#!/usr/bin/env python3
#
# app/middleware/__init__.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Middleware modules for WireBuddy."""

from .csrf import CSRFMiddleware

__all__ = ["CSRFMiddleware"]
