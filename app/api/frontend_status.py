#!/usr/bin/env python3
#
# app/api/frontend_status.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Status page route and status-related helpers."""

from __future__ import annotations

import asyncio
import enum
import ipaddress
import logging
import os
import socket
import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from gillbates_public_ip import PublicIPDetector

from ..db import speedtest_series, tsdb
from ..db.sqlite_interfaces import list_interfaces
from ..db.sqlite_runtime import db_call_or
from ..db.sqlite_settings import get_setting, get_speedtest_last_result
from ..dns import ingestion as dns_ingestion
from ..dns import unbound
from ..utils.coerce import BOOL_TRUE_VALUES
from ..utils.config import TRUSTED_PROXIES_ENV, get_config, get_explicit_trusted_proxy_networks
from ..utils.deps import get_conn
from ..utils.formatting import format_optional_bandwidth_mbit
from ..utils.network import parse_ip, walk_forwarded_chain
from ..utils.rate_limit import RATE_LIMIT_DEFAULT, rate_limit
from ..utils.socket_peer import socket_peer_ip
from .auth import _get_client_ip, get_current_user_optional
from .frontend_shared import extract_geo_fields, lookup_ip_cached, router, templates

_log = logging.getLogger(__name__)

_STATUS_ENABLE_KEY = "enable_status_page"
_STATUS_PROBE_DOMAIN = "cloudflare.com"
_STATUS_OUTBOUND_CACHE_TTL = 300.0
_public_ip_detector = PublicIPDetector(cache_ttl=_STATUS_OUTBOUND_CACHE_TTL, timeout=3.0, budget=6.0)
_STATUS_DNS_PROBE_CACHE_TTL = 60.0
_STATUS_DNS_LEAK_CACHE_TTL = 60.0
_STATUS_DNS_LEAK_VERIFY_WINDOW_SECONDS = 900
_STATUS_DNS_LEAK_VERIFY_MAX_QUERIES = 5000
_STATUS_DNS_LEAK_CACHE_MAX_SIZE = 2000

_dns_probe_cache: tuple[bool, str, float, tuple[str, ...]] | None = None
_dns_leak_cache: dict[tuple[str, str], tuple[str, str, float]] = {}
_dns_probe_cache_lock = asyncio.Lock()
_dns_leak_cache_lock = asyncio.Lock()


class CheckState(enum.StrEnum):
	OK = "ok"
	WARN = "warn"
	ERROR = "error"
	INFO = "info"


@dataclass(frozen=True)
class StatusClientContext:
	"""Resolved status-page client context."""

	client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
	matched_iface: sqlite3.Row | None
	auth_ip_source: str
	socket_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
	forwarded_ip: str | None


def _is_status_page_enabled(conn: sqlite3.Connection) -> bool:
	"""Return whether the public internal status page is enabled."""
	value = get_setting(conn, _STATUS_ENABLE_KEY, "0")
	return str(value or "").strip().lower() in BOOL_TRUE_VALUES


def _parse_interface_network(raw: str | None) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
	"""Parse interface CIDR into an IP network."""
	text = str(raw or "").strip()
	if not text:
		return None
	try:
		return ipaddress.ip_interface(text).network
	except ValueError:
		return None


def _iter_peer_vpn_ips(peer_address: str | None) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
	"""Parse comma-separated peer addresses into VPN IPs."""
	peer_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
	for part in str(peer_address or "").split(","):
		item = part.strip()
		if not item:
			continue
		try:
			peer_ips.append(ipaddress.ip_interface(item).ip)
		except ValueError:
			continue
	return tuple(peer_ips)


def _ip_in_networks(
	ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
	networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
	"""Return True when ip belongs to any network (version-aware)."""
	for network in networks:
		if ip_obj.version != network.version:
			continue
		if ip_obj in network:
			return True
	return False


def _find_client_interface(
	conn: sqlite3.Connection,
	client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> sqlite3.Row | None:
	"""Return the matching WireGuard interface row for a client IP, if any."""
	interfaces = list_interfaces(conn)
	_log.debug(
		"/status: checking client_ip=%s against %d interfaces",
		client_ip,
		len(interfaces),
	)
	for iface in interfaces:
		networks = (
			_parse_interface_network(iface["address"]),
			_parse_interface_network(iface["address6"]),
		)
		_log.debug(
			"/status: iface=%s address=%r address6=%r → networks=%s",
			iface["name"],
			iface["address"],
			iface["address6"],
			networks,
		)
		for network in networks:
			if network is None:
				continue
			if client_ip.version != network.version:
				continue
			if client_ip in network:
				_log.debug("/status: matched iface=%s network=%s", iface["name"], network)
				return iface
	_log.debug("/status: no interface matched for client_ip=%s", client_ip)
	return None


def _pick_forwarded_client_ip(
	x_forwarded_for: str,
	trusted_proxies: set[str],
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
	"""Return nearest untrusted client IP from X-Forwarded-For chain.

	A hop is skipped when it is either listed in ``trusted_proxies`` (the
	string form of the current socket peer) or matches the same CIDR trust
	rules used for the socket hop. Comparing only against the socket peer would
	stop at the first internal proxy in a multi-proxy chain and report that
	proxy as the client. An unparseable hop ends the walk with ``None``.
	"""
	return walk_forwarded_chain(
		x_forwarded_for,
		lambda ip: str(ip) in trusted_proxies or _is_trusted_status_proxy_hop(ip),
	)


def _is_non_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
	"""True for private, loopback and link-local addresses (not a public client IP)."""
	return ip.is_private or ip.is_loopback or ip.is_link_local


def _find_peer_public_ip_for_vpn_ip(
	conn: sqlite3.Connection,
	interface_name: str,
	vpn_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
	"""Resolve peer public endpoint IP from stored peer VPN address + last_client_ip."""
	try:
		rows = conn.execute(
			"""
			SELECT peer_address, last_client_ip
			FROM peers
			WHERE interface = ?
			  AND peer_address IS NOT NULL
			  AND last_client_ip IS NOT NULL
			""",
			(interface_name,),
		).fetchall()
	except sqlite3.Error as exc:
		_log.warning("Failed to query peers for public IP resolution: %s", exc)
		return None

	for row in rows:
		for peer_ip in _iter_peer_vpn_ips(row["peer_address"]):
			if peer_ip != vpn_ip:
				continue
			candidate = parse_ip(str(row["last_client_ip"] or "").strip())
			if candidate is None:
				return None
			if _is_non_public(candidate):
				return None
			return str(candidate)

	return None


def _find_node_outbound_ip(
	conn: sqlite3.Connection,
	interface_name: str,
	vpn_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
	"""If the peer at vpn_ip is assigned to a remote node, return the node's public IP.

	The node's public IP is the last_client_ip of the node's tunnel peer on master,
	which reflects the IP address the node connects from.
	"""
	try:
		# Find the peer by matching VPN IP against peer_address in the given interface
		rows = conn.execute(
			"""
			SELECT node_id, peer_address
			FROM peers
			WHERE interface = ?
			  AND peer_address IS NOT NULL
			  AND node_id IS NOT NULL
			""",
			(interface_name,),
		).fetchall()
	except sqlite3.Error:
		return None

	for row in rows:
		for peer_ip in _iter_peer_vpn_ips(row["peer_address"]):
			if peer_ip == vpn_ip:
				# Found the peer's node_id — now look up tunnel peer's public IP
				node_row = conn.execute(
					"SELECT tunnel_peer_id FROM nodes WHERE id = ?",
					(row["node_id"],),
				).fetchone()
				if not node_row or not node_row["tunnel_peer_id"]:
					return None
				tunnel = conn.execute(
					"SELECT last_client_ip FROM peers WHERE id = ?",
					(node_row["tunnel_peer_id"],),
				).fetchone()
				if not tunnel or not tunnel["last_client_ip"]:
					return None
				candidate = parse_ip(str(tunnel["last_client_ip"]).strip())
				if candidate and not _is_non_public(candidate):
					return str(candidate)
				return None

	return None


def _resolve_public_client_ip(
	conn: sqlite3.Connection,
	client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
	matched_iface: sqlite3.Row | None,
	forwarded_ip_value: str | None,
) -> str | None:
	"""Best-effort public client IP for GeoIP/ASN display on status page."""
	if not _is_non_public(client_ip):
		return str(client_ip)

	forwarded_ip = parse_ip(forwarded_ip_value)
	if forwarded_ip and not _is_non_public(forwarded_ip):
		return str(forwarded_ip)

	if matched_iface is not None:
		return _find_peer_public_ip_for_vpn_ip(conn, matched_iface["name"], client_ip)

	return None


def _dns_probe_targets(iface: sqlite3.Row | None) -> tuple[str, ...]:
	"""Resolve candidate internal resolver targets for DNS probe."""
	targets: list[str] = []

	def _add(value: str | None) -> None:
		ip_obj = parse_ip(value)
		if ip_obj is None:
			return
		normalized = str(ip_obj)
		if normalized not in targets:
			targets.append(normalized)

	if iface is not None:
		for key in ("address", "address6"):
			raw = str(iface[key] or "").strip()
			if not raw:
				continue
			try:
				_add(str(ipaddress.ip_interface(raw).ip))
			except ValueError:
				continue

	_add("127.0.0.1")
	_add("::1")
	return tuple(targets)


def _dns_probe_query(server_ip: str) -> tuple[bool, str]:
	"""Perform one UDP DNS A query against a specific resolver IP."""
	query_id = int.from_bytes(os.urandom(2), "big")
	header = query_id.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
	labels = [part for part in _STATUS_PROBE_DOMAIN.strip(".").split(".") if part]
	qname_parts: list[bytes] = []
	for label in labels:
		encoded = label.encode("idna")
		if len(encoded) == 0 or len(encoded) > 63:
			return False, f"Invalid DNS probe label length in domain {_STATUS_PROBE_DOMAIN!r}"
		qname_parts.append(bytes((len(encoded),)) + encoded)
	qname = b"".join(qname_parts) + b"\x00"
	question = qname + b"\x00\x01\x00\x01"
	packet = header + question

	family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
	try:
		with socket.socket(family, socket.SOCK_DGRAM) as sock:
			sock.settimeout(2.0)
			sock.sendto(packet, (server_ip, 53))
			response, _ = sock.recvfrom(2048)
			if len(response) < 12:
				return False, f"Invalid DNS response from {server_ip}:53"
			if response[0:2] != query_id.to_bytes(2, "big"):
				return False, f"Mismatched DNS response ID from {server_ip}:53"
			flags = int.from_bytes(response[2:4], "big")
			rcode = flags & 0x000F
			ancount = int.from_bytes(response[6:8], "big")
			if rcode != 0:
				return False, f"Resolver {server_ip}:53 returned RCODE={rcode}"
			if ancount <= 0:
				return False, f"Resolver {server_ip}:53 returned no answers"
			return True, f"Resolved {_STATUS_PROBE_DOMAIN} via internal resolver {server_ip}:53"
	except TimeoutError:
		return False, f"Resolver {server_ip}:53 timed out"
	except OSError as exc:
		return False, f"Resolver {server_ip}:53 unreachable ({exc})"


async def _resolve_dns_probe_cached(iface: sqlite3.Row | None) -> tuple[bool, str]:
	"""Run DNS probe with short TTL cache to avoid repeated lookups."""
	global _dns_probe_cache
	target_key = _dns_probe_targets(iface)

	async with _dns_probe_cache_lock:
		now = time.monotonic()
		if _dns_probe_cache and _dns_probe_cache[3] == target_key and (now - _dns_probe_cache[2]) < _STATUS_DNS_PROBE_CACHE_TTL:
			return _dns_probe_cache[0], _dns_probe_cache[1]

		def _probe_all() -> tuple[bool, str]:
			if not target_key:
				return False, "No internal resolver target available"
			last_error = "Internal resolver probe failed"
			for server_ip in target_key:
				ok, detail = _dns_probe_query(server_ip)
				if ok:
					return True, detail
				last_error = detail
			return False, last_error

		result = await asyncio.to_thread(_probe_all)
		_dns_probe_cache = (result[0], result[1], now, target_key)
		return result


async def _resolve_geo(ip_text: str | None) -> dict[str, str | None]:
	"""Resolve GeoIP data with a safe empty fallback."""
	if not ip_text:
		return {"country_code": None, "city": None, "asn": None, "as_org": None}
	return extract_geo_fields(await asyncio.to_thread(lookup_ip_cached, ip_text))


async def _detect_outbound_ip_cached() -> tuple[str | None, str]:
	"""Detect the outbound IP via the shared detector (TTL-cached, IPv6 preferred like a dual-stack probe)."""
	result = await _public_ip_detector.adetect_all()
	address = result.ipv6.address or result.ipv4.address
	if address:
		return address, "Detected via external probe"
	return None, "Outbound IP probe unavailable"


def _dns_config_indicator(
	iface: sqlite3.Row | None,
) -> tuple[bool | None, str]:
	"""Return a configuration-based DNS leak heuristic (not a runtime leak test)."""
	if iface is None:
		return None, "Not connected via WireGuard – DNS leak check not applicable"

	dns_raw = str(iface["dns"] or "").strip()
	if not dns_raw:
		return False, "Interface has no explicit DNS server configured"

	expected_dns: set[str] = set()
	for key in ("address", "address6"):
		raw = str(iface[key] or "").strip()
		if not raw:
			continue
		try:
			expected_dns.add(str(ipaddress.ip_interface(raw).ip))
		except ValueError:
			continue

	configured_dns = [part.strip() for part in dns_raw.split(",") if part.strip()]
	for dns_entry in configured_dns:
		candidate = dns_entry.split("/")[0].strip()
		try:
			candidate_ip = str(ipaddress.ip_address(candidate))
		except ValueError:
			continue
		if candidate_ip in expected_dns:
			return True, "Peer DNS is configured to use WireBuddy resolver"

	return False, "Interface DNS does not point to local WireBuddy resolver"


def _parse_iso_ts(value: str) -> datetime | None:
	"""Parse ISO timestamp from DNS TSDB rows to timezone-aware UTC datetime."""
	text = str(value or "").strip()
	if not text:
		return None
	if text.endswith("Z"):
		text = text[:-1] + "+00:00"
	try:
		ts = datetime.fromisoformat(text)
	except ValueError:
		return None
	if ts.tzinfo is None:
		return ts.replace(tzinfo=UTC)
	return ts.astimezone(UTC)


async def _store_dns_leak_result(cache_key: tuple[str, str], result: tuple[str, str], now_mono: float) -> None:
	"""Cache a leak-indicator result and prune expired entries once the cache is full."""
	async with _dns_leak_cache_lock:
		_dns_leak_cache[cache_key] = (result[0], result[1], now_mono)
		if len(_dns_leak_cache) > _STATUS_DNS_LEAK_CACHE_MAX_SIZE:
			cutoff = now_mono - _STATUS_DNS_LEAK_CACHE_TTL
			for k in [k for k, v in _dns_leak_cache.items() if v[2] < cutoff]:
				del _dns_leak_cache[k]


async def _dns_leak_indicator(
	client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
	iface: sqlite3.Row | None,
) -> tuple[str, str]:
	"""Return DNS leak status with runtime verification from Unbound-ingested queries.

	Runtime verification (DNS logs) takes precedence over static config checks.
	If DNS queries from this client are seen in WireBuddy logs, that proves
	the client is using WireBuddy DNS regardless of interface config.
	"""
	config_ok, config_detail = _dns_config_indicator(iface)
	if config_ok is None:
		return CheckState.INFO, config_detail

	cache_key = (str(client_ip), str(iface["name"]) if iface is not None else "")
	now_mono = time.monotonic()

	async with _dns_leak_cache_lock:
		cached = _dns_leak_cache.get(cache_key)
		if cached and (now_mono - cached[2]) < _STATUS_DNS_LEAK_CACHE_TTL:
			return cached[0], cached[1]

	try:
		cfg = get_config()
		queries = await asyncio.to_thread(
			dns_ingestion.read_recent_queries,
			Path(cfg.dns_dir),
			_STATUS_DNS_LEAK_VERIFY_MAX_QUERIES,
		)
	except OSError as exc:
		_log.warning("DNS leak runtime verification failed: %s", exc)
		if config_ok:
			result = (CheckState.WARN, (f"{config_detail}; runtime verification unavailable (could not read recent DNS logs)"))
		else:
			result = (CheckState.WARN, config_detail)
		await _store_dns_leak_result(cache_key, result, now_mono)
		return result

	# Perform the expensive work outside the lock so parallel requests don't block.

	client_ip_text = str(client_ip)
	now = datetime.now(UTC)
	window = _STATUS_DNS_LEAK_VERIFY_WINDOW_SECONDS

	# Scan ALL rows to find the most recent match (don't assume sort order)
	best_age: int | None = None
	for row in queries:
		if str(row.get("client", "")).strip() != client_ip_text:
			continue
		ts = _parse_iso_ts(str(row.get("ts", "")))
		if ts is None:
			continue
		age_s = max(0, int((now - ts).total_seconds()))
		if age_s <= window and (best_age is None or age_s < best_age):
			best_age = age_s

	if best_age is not None:
		age_label = "just now" if best_age < 60 else f"{best_age // 60}m ago"
		result = (CheckState.OK, f"Verified via WireBuddy DNS logs ({age_label})")
		await _store_dns_leak_result(cache_key, result, now_mono)
		return result

	# No recent DNS queries found from this client
	window_min = max(1, window // 60)
	result = (CheckState.WARN, (f"No DNS query from this client seen in WireBuddy logs within last {window_min} minutes"))
	await _store_dns_leak_result(cache_key, result, now_mono)
	return result


def _format_relative_time(ts: datetime, *, now: datetime | None = None) -> str:
	"""Format a datetime as a compact relative label."""
	now_utc = datetime.now(UTC) if now is None else now.astimezone(UTC)
	ts_utc = ts.astimezone(UTC)
	diff = max(0, int((now_utc - ts_utc).total_seconds()))
	if diff < 60:
		return "just now"
	if diff < 3600:
		return f"{diff // 60}m ago"
	if diff < 86400:
		return f"{diff // 3600}h ago"
	return f"{diff // 86400}d ago"


def _format_speedtest_server(value: object) -> str:
	"""Return a compact host label for a speedtest server."""
	text = str(value or "").strip()
	if not text:
		return "unknown server"
	try:
		parsed = urlparse(text)
		if parsed.hostname:
			return parsed.hostname
	except ValueError:
		pass
	return text


def _latest_speedtest_check() -> dict[str, object]:
	"""Build a health-card payload from the latest stored speedtest result."""
	cfg = get_config()
	now = datetime.now(UTC)
	stored = db_call_or(cfg.db_path, get_speedtest_last_result, default=None)
	stored = stored if isinstance(stored, dict) else {}
	try:
		# The stored last result outlives the series retention; the series covers a result without it.
		latest = stored if stored.get("ts") else speedtest_series.latest(cfg.tsdb_dir, speedtest_series.MASTER_SOURCE, now - timedelta(days=90), now)
	except (OSError, ValueError, tsdb.TsdbError) as exc:
		_log.warning("Failed to read latest speedtest result: %s", exc)
		return {
			"title": "Last Speedtest",
			"state": CheckState.WARN,
			"label": "WARN",
			"detail": "Latest speedtest result could not be read",
		}

	if latest is None:
		return {
			"title": "Last Speedtest",
			"state": CheckState.INFO,
			"label": "N/A",
			"detail": "No speedtest result available yet",
		}

	data = dict(latest)
	data["server"] = stored.get("server")
	status = str(data.get("status") or "").strip().lower()
	age_label = _format_relative_time(datetime.fromisoformat(data["ts"]))
	server_label = _format_speedtest_server(data.get("server"))

	if status == "ok":
		download = data.get("download_mbit")
		upload = data.get("upload_mbit")
		rtt = data.get("rtt_ms")
		# Numbers are emitted raw (data-wb-*) so the browser formats them in its locale;
		# "text" is only the no-JavaScript fallback.
		detail_parts: list[dict[str, object]] = []
		download_label = format_optional_bandwidth_mbit(download, gbit_digits=2, mbit_digits=2)
		upload_label = format_optional_bandwidth_mbit(upload, gbit_digits=2, mbit_digits=2)
		if download_label:
			detail_parts.append({"kind": "bandwidth", "value": download, "digits": 2, "text": download_label, "suffix": " down"})
		if upload_label:
			detail_parts.append({"kind": "bandwidth", "value": upload, "digits": 2, "text": upload_label, "suffix": " up"})
		if isinstance(rtt, (int, float)) and not isinstance(rtt, bool):
			detail_parts.append({"kind": "fixed", "value": rtt, "digits": 2, "text": f"{rtt:.2f}", "suffix": " ms RTT"})
		detail_parts.append({"text": server_label})
		return {
			"title": "Last Speedtest",
			"state": CheckState.OK,
			"label": "OK",
			"detail": " \u2022 ".join([f"{part['text']}{part.get('suffix', '')}" for part in detail_parts] + [age_label]),
			"detail_parts": detail_parts,
			"age_label": age_label,
		}

	error_text = str(data.get("error") or "").strip()
	status_label = status or "unknown"
	detail = f"Last run {age_label} on {server_label} ended with status: {status_label}"
	if error_text:
		detail = f"{detail} ({error_text})"
	return {
		"title": "Last Speedtest",
		"state": CheckState.WARN,
		"label": "WARN",
		"detail": detail,
	}


def _is_trusted_status_proxy_hop(
	socket_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
) -> bool:
	"""Return True if socket peer should be trusted as reverse-proxy hop for /status.

	Trust model (in order):
	1. Loopback addresses (127.0.0.1, ::1) are always trusted
	2. Explicitly configured CIDRs via WIREBUDDY_TRUSTED_PROXIES
	3. All other addresses are NOT trusted (security-first default)

	To trust LAN proxies, configure WIREBUDDY_TRUSTED_PROXIES explicitly. Unlike
	the auth-layer default (which also trusts loopback out of the box), this
	check's non-loopback trust starts empty until configured.
	"""
	if socket_ip_obj is None:
		return False
	if socket_ip_obj.is_loopback:
		return True
	trusted_networks = get_explicit_trusted_proxy_networks()
	if trusted_networks:
		return _ip_in_networks(socket_ip_obj, trusted_networks)
	# Security: Don't auto-trust private IPs - require explicit configuration
	return False


async def _resolve_status_client_context(
	request: Request,
	conn: sqlite3.Connection,
	user: sqlite3.Row | None,
) -> StatusClientContext:
	"""Resolve and authorize status page client context."""
	client_ip_obj = parse_ip(_get_client_ip(request))
	if client_ip_obj is None:
		_log.warning("/status: could not determine client IP, returning 403")
		raise HTTPException(status_code=403, detail="Forbidden")

	auth_ip_source = "direct"
	forwarded_ip_value: str | None = None
	socket_ip_obj = parse_ip(socket_peer_ip(request.scope))

	_log.debug(
		"/status: client_ip=%s socket_ip=%s user=%s",
		client_ip_obj,
		socket_ip_obj,
		user["id"] if user else None,
	)

	matched_iface = await asyncio.to_thread(_find_client_interface, conn, client_ip_obj)

	if matched_iface is None:
		forwarded_for = request.headers.get("X-Forwarded-For", "")
		x_real_ip = request.headers.get("X-Real-IP", "")
		_log.debug(
			"/status: proxy headers X-Forwarded-For=%r X-Real-IP=%r socket_ip=%s",
			forwarded_for,
			x_real_ip,
			socket_ip_obj,
		)
		if socket_ip_obj and (forwarded_for or x_real_ip):
			if _is_trusted_status_proxy_hop(socket_ip_obj):
				fallback_trusted = {str(socket_ip_obj)}
				forwarded_ip_obj = _pick_forwarded_client_ip(forwarded_for, fallback_trusted)
				forwarded_ip_value = str(forwarded_ip_obj) if forwarded_ip_obj is not None else None
				if forwarded_ip_obj is not None:
					forwarded_iface = await asyncio.to_thread(_find_client_interface, conn, forwarded_ip_obj)
					if forwarded_iface is not None:
						client_ip_obj = forwarded_ip_obj
						matched_iface = forwarded_iface
						auth_ip_source = "x-forwarded-for-local-hop"
						_log.debug(
							"/status: accepted forwarded client IP %s via local proxy hop %s",
							client_ip_obj,
							socket_ip_obj,
						)
				if matched_iface is None and x_real_ip:
					real_ip_obj = parse_ip(x_real_ip.split(",")[0].strip())
					if real_ip_obj is not None:
						real_ip_iface = await asyncio.to_thread(_find_client_interface, conn, real_ip_obj)
						if real_ip_iface is not None:
							client_ip_obj = real_ip_obj
							matched_iface = real_ip_iface
							auth_ip_source = "x-real-ip-local-hop"
							forwarded_ip_value = str(real_ip_obj)
							_log.debug(
								"/status: accepted X-Real-IP client %s via local proxy hop %s",
								client_ip_obj,
								socket_ip_obj,
							)
			else:
				# Proxy headers present but socket IP not in trusted list
				_log.warning(
					"/status: ignoring proxy headers from untrusted source %s (set %s to trust this proxy)",
					socket_ip_obj,
					TRUSTED_PROXIES_ENV,
				)

	if matched_iface is None and user and user["is_admin"]:
		auth_ip_source = "admin-token"
		_log.debug("/status: admin override access granted for user_id=%s", user["id"])
	elif matched_iface is None:
		raise HTTPException(status_code=403, detail="Forbidden")

	return StatusClientContext(
		client_ip=client_ip_obj,
		matched_iface=matched_iface,
		auth_ip_source=auth_ip_source,
		socket_ip=socket_ip_obj,
		forwarded_ip=forwarded_ip_value,
	)


async def _is_unbound_running_safe() -> bool:
	"""Best-effort unbound running check."""
	try:
		return await unbound.is_running()
	except FileNotFoundError:
		return False
	except OSError as exc:
		_log.debug("Unbound running check failed: %s", exc)
		return False


async def _run_status_health_checks(
	client_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
	matched_iface: sqlite3.Row | None,
	conn: sqlite3.Connection | None = None,
) -> tuple[list[dict[str, str]], str | None]:
	"""Compute status checks and outbound IP details."""
	# Check if client is connected via a remote node — use node's public IP
	node_outbound_ip: str | None = None
	if matched_iface is not None and conn is not None:
		node_outbound_ip = await asyncio.to_thread(
			_find_node_outbound_ip,
			conn,
			matched_iface["name"],
			client_ip_obj,
		)

	last_speedtest, dns_running, dns_probe_result, leak_result, outbound_result = await asyncio.gather(
		asyncio.to_thread(_latest_speedtest_check),
		_is_unbound_running_safe(),
		_resolve_dns_probe_cached(matched_iface),
		_dns_leak_indicator(client_ip_obj, matched_iface),
		_detect_outbound_ip_cached(),
	)

	dns_probe_ok, dns_probe_detail = dns_probe_result
	if matched_iface is None:
		dns_health = {"state": CheckState.INFO, "label": "N/A", "detail": "Not connected via WireGuard – DNS check not applicable"}
	elif dns_running and dns_probe_ok:
		dns_health = {"state": CheckState.OK, "label": "OK", "detail": dns_probe_detail}
	elif dns_probe_ok:
		dns_health = {"state": CheckState.WARN, "label": "WARN", "detail": "Resolver probe passed, Unbound process not detected"}
	else:
		dns_health = {"state": CheckState.ERROR, "label": "ERROR", "detail": dns_probe_detail}

	leak_state, leak_detail = leak_result
	if leak_state == CheckState.OK:
		leak_label = "OK"
	elif leak_state == CheckState.INFO:
		leak_label = "N/A"
	else:
		leak_label = "WARN"
	leak_health = {"state": leak_state, "label": leak_label, "detail": leak_detail}

	# Use node outbound IP if the client is connected via a remote node,
	# otherwise fall back to the master's outbound IP
	if node_outbound_ip:
		outbound_ip = node_outbound_ip
		outbound_detail = "Detected via node endpoint"
	else:
		outbound_ip, outbound_detail = outbound_result
	outbound_state = CheckState.OK if outbound_ip else CheckState.WARN
	outbound_label = "OK" if outbound_ip else "WARN"

	checks = [
		last_speedtest,
		{"title": "DNS Resolution", **dns_health},
		{"title": "DNS Leak Indicator", **leak_health},
		{"title": "Outbound IP Probe", "state": outbound_state, "label": outbound_label, "detail": outbound_detail},
	]
	return checks, outbound_ip


@router.get("/status", response_class=HTMLResponse, dependencies=[Depends(rate_limit(RATE_LIMIT_DEFAULT))])
async def status_page(
	request: Request,
	conn: sqlite3.Connection = Depends(get_conn),
	user: sqlite3.Row | None = Depends(get_current_user_optional),
):
	"""Public internal status page (WireGuard clients only)."""
	if not await asyncio.to_thread(_is_status_page_enabled, conn):
		return templates.TemplateResponse(
			request,
			name="status_disabled.html",
			context={},
			status_code=404,
		)

	context = await _resolve_status_client_context(
		request,
		conn,
		user,
	)

	public_client_ip = await asyncio.to_thread(
		_resolve_public_client_ip,
		conn,
		context.client_ip,
		context.matched_iface,
		context.forwarded_ip,
	)
	client_geo_fields = await _resolve_geo(public_client_ip)

	checks, outbound_ip = await _run_status_health_checks(context.client_ip, context.matched_iface, conn)

	outbound_geo_fields = await _resolve_geo(outbound_ip)

	return templates.TemplateResponse(
		request,
		name="status.html",
		context={
			"client_ip": str(context.client_ip),
			"public_client_ip": public_client_ip or "n/a",
			"public_client_country_code": client_geo_fields["country_code"],
			"public_client_city": client_geo_fields["city"],
			"public_client_as_org": client_geo_fields["as_org"],
			"client_ip_source": context.auth_ip_source,
			"socket_ip": str(context.socket_ip) if context.socket_ip is not None else "n/a",
			"forwarded_ip": context.forwarded_ip or "n/a",
			"outbound_ip": outbound_ip or "n/a",
			"outbound_country_code": outbound_geo_fields["country_code"],
			"outbound_city": outbound_geo_fields["city"],
			"outbound_as_org": outbound_geo_fields["as_org"],
			"interface_name": context.matched_iface["name"] if context.matched_iface is not None else "n/a",
			"checks": checks,
		},
	)
