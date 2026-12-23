#!/usr/bin/env python3
#
# app/models/peers.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WireGuard peer-related Pydantic models."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator

__all__ = [
	"WG_KEY_RE",
	"PeerConfig",
	"PeerCreate",
	"PeerPublic",
	"PeerStats",
	"PeerUpdate",
]

_INTERFACE_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9_-]{0,14}\Z")
WG_KEY_RE = re.compile(r"\A[A-Za-z0-9+/]{43}=\Z")
_BLOCKLIST_ID_RE = re.compile(r"\A[a-z0-9_-]{1,64}\Z")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NODE_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")
_PEER_NAME_RE = re.compile(r"\A[a-zA-Z0-9._\-# ']+\Z")


def _validate_interface_name(value: str) -> str:
	value = value.strip()
	if not _INTERFACE_RE.fullmatch(value):
		raise ValueError("Interface must start with letter, max 15 chars, alphanumeric with - or _")
	return value


def _validate_wg_key(value: str | None) -> str | None:
	if value is None:
		return value
	value = value.strip()
	if not WG_KEY_RE.fullmatch(value):
		raise ValueError("Invalid WireGuard key format")
	return value


def _parse_comma_separated_list(value: str, *, field_name: str) -> list[str]:
	"""Parse and normalize a comma-separated string (e.g., WireGuard allowed_ips, DNS).

	Args:
		value: Comma-separated string
		field_name: Field name for error messages

	Returns:
		List of stripped, deduplicated items (order preserved)
	"""
	items = [item.strip() for item in value.split(",") if item.strip()]
	if not items:
		raise ValueError(f"{field_name} must not be empty")
	# An IPv6 zone id may hold any text, including newlines that would add config lines such as PostUp.
	if any("%" in item for item in items):
		raise ValueError(f"{field_name} must not contain a zone id")
	return list(dict.fromkeys(items))


def _validate_cidr_list(value: str, *, field_name: str) -> str:
	items = _parse_comma_separated_list(value, field_name=field_name)
	for item in items:
		try:
			ipaddress.ip_network(item, strict=False)
		except ValueError as exc:
			raise ValueError(f"Invalid CIDR in {field_name}: {item!r}") from exc
	return ", ".join(items)


def _validate_interface_list(value: str, *, field_name: str) -> str:
	items = _parse_comma_separated_list(value, field_name=field_name)
	for item in items:
		try:
			ipaddress.ip_interface(item)
		except ValueError as exc:
			raise ValueError(f"Invalid interface address in {field_name}: {item!r}") from exc
	return ", ".join(items)


def _validate_ip_list(value: str, *, field_name: str) -> str:
	items = _parse_comma_separated_list(value, field_name=field_name)
	for item in items:
		try:
			ipaddress.ip_address(item)
		except ValueError as exc:
			raise ValueError(f"Invalid IP address in {field_name}: {item!r}") from exc
	return ", ".join(items)


def _validate_hostname(host: str) -> str:
	if len(host) > 253:
		raise ValueError("Host is too long")
	# Reject numeric-only hostnames that look like invalid IPs
	if host.replace(".", "").isdigit():
		raise ValueError("Invalid IP address (numeric hostname rejected)")
	labels = host.split(".")
	if any(not label for label in labels):
		raise ValueError("Host contains an empty label")
	if not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
		raise ValueError("Host contains invalid characters")
	return host.lower()


def _validate_endpoint_value(value: str | None) -> str | None:
	if value is None:
		return value
	candidate = value.strip()
	if not candidate:
		return None
	if any(char.isspace() or not char.isprintable() for char in candidate):
		raise ValueError("Endpoint must not contain whitespace or control characters")

	if candidate.startswith("["):
		match = re.fullmatch(r"\[([^\]]+)\]:(\d{1,5})", candidate)
		if not match:
			raise ValueError(f"Invalid endpoint format: {candidate!r}")
		host = match.group(1)
		port_raw = match.group(2)
		try:
			address = ipaddress.ip_address(host)
		except ValueError as exc:
			raise ValueError(f"Invalid IPv6 endpoint host: {host!r}") from exc
		if address.version != 6:
			raise ValueError(f"Bracketed endpoint must contain IPv6 address, got IPv4: {host!r}")
	else:
		if candidate.count(":") != 1:
			raise ValueError(f"Invalid endpoint format: {candidate!r}")
		host, port_raw = candidate.rsplit(":", 1)
		host = host.strip()
		if not host:
			raise ValueError(f"Invalid endpoint format: {candidate!r}")
		try:
			ipaddress.ip_address(host)
		except ValueError:
			_validate_hostname(host)

	if not (port_raw.isascii() and port_raw.isdigit()):
		raise ValueError(f"Endpoint port must be numeric: {port_raw!r}")
	port = int(port_raw)
	if port < 1 or port > 65535:
		raise ValueError(f"Endpoint port out of range: {port}")
	return candidate


def _validate_blocklist_ids(value: list[str] | None) -> list[str] | None:
	if value is None:
		return value
	validated: list[str] = []
	for item in value:
		candidate = item.strip()
		if not _BLOCKLIST_ID_RE.fullmatch(candidate):
			raise ValueError(f"Invalid blocklist ID: {item!r}")
		validated.append(candidate)
	return list(dict.fromkeys(validated))


# Remote nodes do not enforce client isolation, so the combination is refused instead of silently ignored.
_ISOLATION_NODE_MSG = "client_isolation is only enforced on the master and cannot be combined with node_id or allow_all_nodes"


def _validate_node_id(value: str | None) -> str | None:
	if value is None:
		return value
	value = value.strip()
	if not _NODE_ID_RE.fullmatch(value):
		raise ValueError("node_id must be a 32-character hexadecimal string")
	return value


class PeerCreate(BaseModel):
	"""Peer creation payload."""

	name: str = Field(..., min_length=1, max_length=128, description="Display name for this peer (required)")
	allowed_ips: str = Field(..., min_length=1, max_length=256)
	allowed_ips_mode: Literal["full", "split", "custom"] = "full"
	client_isolation: bool = Field(
		default=False,
		description="Block peer-to-peer communication via server-side firewall rules",
	)
	endpoint: str | None = Field(None, max_length=256)
	interface: str = Field(default="wg0", max_length=15)
	node_id: str | None = Field(
		None,
		max_length=64,
		description="Assign peer to a remote node (null=local/master)",
	)
	allow_all_nodes: bool = Field(
		default=False,
		description="Allow peer to connect to all nodes with same credentials (roaming)",
	)
	use_adblocker: bool = True
	dns_logging_enabled: bool = Field(
		default=True,
		description="Enable DNS query logging for this peer",
	)
	blocklist_ids: list[str] | None = Field(
		None,
		max_length=32,
		description="Enabled blocklist IDs (null=all, []=none, ['ads','porn']=specific)",
	)

	# Optional: provide keys, or let server generate them
	public_key: str | None = None
	private_key: str | None = None
	preshared_key: str | None = None

	@field_validator("name")
	@classmethod
	def name_not_blank(cls, v: str) -> str:
		if not v or not v.strip():
			raise ValueError("Peer name is required and cannot be blank")
		v = v.strip()
		if not _PEER_NAME_RE.fullmatch(v):
			raise ValueError("Peer name contains invalid characters (allowed: alphanumeric, '.', '_', '-', '#', space, apostrophe)")
		return v

	@field_validator("interface")
	@classmethod
	def interface_valid(cls, v: str) -> str:
		return _validate_interface_name(v)

	@field_validator("allowed_ips")
	@classmethod
	def allowed_ips_valid(cls, v: str) -> str:
		return _validate_cidr_list(v, field_name="allowed_ips")

	@field_validator("endpoint")
	@classmethod
	def endpoint_valid(cls, v: str | None) -> str | None:
		return _validate_endpoint_value(v)

	@field_validator("blocklist_ids")
	@classmethod
	def blocklist_ids_valid(cls, v: list[str] | None) -> list[str] | None:
		return _validate_blocklist_ids(v)

	@field_validator("node_id")
	@classmethod
	def node_id_valid(cls, v: str | None) -> str | None:
		return _validate_node_id(v)

	@field_validator("public_key", "private_key", "preshared_key")
	@classmethod
	def validate_key(cls, v: str | None) -> str | None:
		return _validate_wg_key(v)

	@model_validator(mode="after")
	def validate_key_consistency(self):
		"""Require both keys together or neither; preshared_key stays independent."""
		if bool(self.public_key) != bool(self.private_key):
			raise ValueError("Provide both private and public key, or neither")
		return self

	@model_validator(mode="after")
	def validate_allowed_ips_mode_consistency(self):
		"""Validate allowed_ips matches allowed_ips_mode."""
		if self.allowed_ips_mode == "full":
			expected = {"0.0.0.0/0", "::/0"}
			actual = {ip.strip() for ip in self.allowed_ips.split(",")}
			if not actual.issuperset(expected):
				raise ValueError("allowed_ips_mode='full' requires both 0.0.0.0/0 and ::/0 in allowed_ips")
		return self

	@model_validator(mode="after")
	def validate_node_scope(self):
		"""Disallow conflicting roaming and fixed-node assignments."""
		if self.allow_all_nodes and self.node_id is not None:
			raise ValueError("allow_all_nodes cannot be combined with node_id")
		if self.client_isolation and (self.allow_all_nodes or self.node_id is not None):
			raise ValueError(_ISOLATION_NODE_MSG)
		return self


class PeerUpdate(BaseModel):
	"""Peer update payload."""

	name: str | None = Field(None, max_length=128)
	allowed_ips: str | None = Field(None, max_length=256)
	allowed_ips_mode: Literal["full", "split", "custom"] | None = None
	client_isolation: bool | None = Field(
		None,
		description="Block peer-to-peer communication via server-side firewall rules",
	)
	endpoint: str | None = Field(None, max_length=256)
	is_enabled: bool | None = None
	use_adblocker: bool | None = None
	dns_logging_enabled: bool | None = None
	blocklist_ids: list[str] | None = Field(
		None,
		max_length=32,
		description="Enabled blocklist IDs (null=all, []=none, ['ads','porn']=specific)",
	)
	node_id: str | None = Field(
		None,
		max_length=64,
		description="Migrate peer to a different node (null=local/master)",
	)
	allow_all_nodes: bool | None = Field(
		None,
		description="Allow peer to connect to all nodes with same credentials (roaming)",
	)

	@field_validator("name")
	@classmethod
	def name_not_blank_if_provided(cls, v: str | None) -> str | None:
		if v is None:
			return v
		v = v.strip()
		if not v:
			raise ValueError("Peer name cannot be blank")
		if not _PEER_NAME_RE.fullmatch(v):
			raise ValueError("Peer name contains invalid characters (allowed: alphanumeric, '.', '_', '-', '#', space, apostrophe)")
		return v

	@field_validator("allowed_ips")
	@classmethod
	def allowed_ips_valid(cls, v: str | None) -> str | None:
		if v is None:
			return v
		return _validate_cidr_list(v, field_name="allowed_ips")

	@field_validator("endpoint")
	@classmethod
	def endpoint_valid(cls, v: str | None) -> str | None:
		return _validate_endpoint_value(v)

	@field_validator("blocklist_ids")
	@classmethod
	def blocklist_ids_valid(cls, v: list[str] | None) -> list[str] | None:
		return _validate_blocklist_ids(v)

	@field_validator("node_id")
	@classmethod
	def node_id_valid(cls, v: str | None) -> str | None:
		return _validate_node_id(v)

	@model_validator(mode="after")
	def validate_mode_consistency(self):
		"""Validate allowed_ips matches allowed_ips_mode when full tunnel is requested."""
		if self.allowed_ips_mode == "full":
			if self.allowed_ips is None:
				raise ValueError("allowed_ips is required when changing allowed_ips_mode to 'full'")
			expected = {"0.0.0.0/0", "::/0"}
			actual = {ip.strip() for ip in self.allowed_ips.split(",")}
			if not actual.issuperset(expected):
				raise ValueError("allowed_ips_mode='full' requires both 0.0.0.0/0 and ::/0 in allowed_ips")
		return self

	@model_validator(mode="after")
	def validate_node_scope(self):
		"""Disallow conflicting roaming and fixed-node assignments."""
		if self.allow_all_nodes is True and self.node_id is not None:
			raise ValueError("allow_all_nodes cannot be combined with node_id")
		if self.client_isolation is True and (self.allow_all_nodes is True or self.node_id is not None):
			raise ValueError(_ISOLATION_NODE_MSG)
		return self


class PeerPublic(BaseModel):
	"""Public peer representation."""

	id: int
	public_key: str
	name: str | None = None
	allowed_ips: str
	allowed_ips_mode: Literal["full", "split", "custom"] = "full"
	client_isolation: bool = False
	peer_address: str | None = None
	endpoint: str | None = None
	interface: str
	node_id: str | None = None
	allow_all_nodes: bool = False
	is_enabled: bool
	use_adblocker: bool = True
	dns_logging_enabled: bool = True
	blocklist_ids: list[str] | None = None  # null=all enabled
	created_at: AwareDatetime
	updated_at: AwareDatetime


class PeerConfig(BaseModel):
	"""Full peer configuration (for QR code / config file)."""

	interface_name: str
	private_key: str = Field(..., repr=False)
	address: str = Field(..., min_length=1, max_length=512)
	dns: str | None = Field(None, max_length=256)
	mtu: int = Field(default=1420, ge=1280, le=65535)
	# Server details
	server_public_key: str
	server_endpoint: str = Field(..., min_length=1, max_length=320)
	allowed_ips: str = Field(default="0.0.0.0/0, ::/0", max_length=512)
	persistent_keepalive: int = Field(default=25, ge=0, le=65535)
	preshared_key: str | None = Field(None, repr=False)

	@field_validator("interface_name")
	@classmethod
	def interface_name_valid(cls, v: str) -> str:
		return _validate_interface_name(v)

	@field_validator("private_key", "server_public_key", "preshared_key")
	@classmethod
	def validate_key(cls, v: str | None) -> str | None:
		return _validate_wg_key(v)

	@field_validator("address")
	@classmethod
	def address_valid(cls, v: str) -> str:
		return _validate_interface_list(v, field_name="address")

	@field_validator("dns")
	@classmethod
	def dns_valid(cls, v: str | None) -> str | None:
		if v is None:
			return v
		return _validate_ip_list(v, field_name="dns")

	@field_validator("server_endpoint")
	@classmethod
	def server_endpoint_valid(cls, v: str) -> str:
		validated = _validate_endpoint_value(v)
		if validated is None:
			raise ValueError("server_endpoint must not be empty")
		return validated

	@field_validator("allowed_ips")
	@classmethod
	def allowed_ips_valid(cls, v: str) -> str:
		return _validate_cidr_list(v, field_name="allowed_ips")

	@staticmethod
	def _sanitize_config_value(value: str) -> str:
		"""Prevent newline injection in WireGuard config."""
		if any(char in value for char in ("\n", "\r", "\x00")):
			raise ValueError(f"Config value contains illegal control character: {value!r}")
		return value.strip()

	def to_wg_config(self) -> str:
		"""Generate WireGuard config file content."""
		# Sanitize all values to prevent config injection
		private_key = self._sanitize_config_value(self.private_key)
		address = self._sanitize_config_value(self.address)
		server_public_key = self._sanitize_config_value(self.server_public_key)
		server_endpoint = self._sanitize_config_value(self.server_endpoint)
		allowed_ips = self._sanitize_config_value(self.allowed_ips)

		parts = [
			f"# WireBuddy peer config for interface {self.interface_name}",
			"[Interface]",
			f"PrivateKey = {private_key}",
			f"Address = {address}",
			f"MTU = {self.mtu}",
		]

		if self.dns:
			dns = self._sanitize_config_value(self.dns)
			parts.append(f"DNS = {dns}")

		parts.extend(
			[
				"",
				"[Peer]",
				f"PublicKey = {server_public_key}",
				f"AllowedIPs = {allowed_ips}",
				f"Endpoint = {server_endpoint}",
				f"PersistentKeepalive = {self.persistent_keepalive}",
			]
		)

		if self.preshared_key:
			psk = self._sanitize_config_value(self.preshared_key)
			parts.append(f"PresharedKey = {psk}")

		return "\n".join(parts) + "\n"


class PeerStats(BaseModel):
	"""Peer statistics from WireGuard."""

	public_key: str
	endpoint: str | None = None
	latest_handshake: AwareDatetime | None = None
	transfer_rx: int = Field(default=0, ge=0)  # bytes received
	transfer_tx: int = Field(default=0, ge=0)  # bytes transmitted
	allowed_ips: str | None = None

	@field_validator("public_key")
	@classmethod
	def public_key_valid(cls, v: str) -> str:
		validated = _validate_wg_key(v)
		if validated is None:
			raise ValueError("public_key must not be empty")
		return validated

	@field_validator("endpoint")
	@classmethod
	def endpoint_valid(cls, v: str | None) -> str | None:
		# WireGuard outputs "(none)" for peers with no endpoint
		if v in (None, "(none)", ""):
			return None
		return _validate_endpoint_value(v)

	@field_validator("allowed_ips")
	@classmethod
	def allowed_ips_valid(cls, v: str | None) -> str | None:
		if v is None:
			return v
		return _validate_cidr_list(v, field_name="allowed_ips")
