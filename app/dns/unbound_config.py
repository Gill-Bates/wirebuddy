#!/usr/bin/env python3
#
# app/dns/unbound_config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Unbound DNS configuration generation and management."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import shutil
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .unbound_constants import (
	BLOCKLIST_REGISTRY,
	CUSTOM_RULES_TAG,
	DNSSEC_ROOT_KEY,
	HOST_LABEL_RE,
	QUERY_LOG,
	UNBOUND_CONF,
	UNBOUND_CONF_DIR,
	UNBOUND_PID_FILE,
	UPSTREAM_ADDR_RE,
	atomic_write_text,
	get_blocklist_file,
	get_custom_client_rules_file,
	get_local_data_file,
)

if TYPE_CHECKING:
	from .custom_rules import ParsedRule

_log = logging.getLogger(__name__)

# Default upstream DNS-over-TLS servers
_DEFAULT_UPSTREAM_DOT: list[str] = [
	"1.1.1.1@853#cloudflare-dns.com",
	"9.9.9.9@853#dns.quad9.net",
	"91.239.100.100@853#anycast.censurfridns.dk",
	"45.90.28.0@853#dns.nextdns.io",
	"194.242.2.2@853#dns.mullvad.net",
]

# ---------------------------------------------------------------------------
# Configuration Helpers
# ---------------------------------------------------------------------------


def _read_total_memory_mb() -> int | None:
	"""Best-effort detection of total system memory in MB."""
	try:
		with Path("/proc/meminfo").open("r", encoding="utf-8") as f:
			for line in f:
				if line.startswith("MemTotal:"):
					parts = line.split()
					if len(parts) >= 3 and parts[1].isdigit() and parts[2].lower() == "kb":
						total_mb = int(parts[1]) // 1024
						return total_mb if total_mb > 0 else None
	except Exception:
		return None
	return None


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
	"""Safely get a field from dict, sqlite3.Row, or object."""
	try:
		return obj[key]
	except KeyError, TypeError, IndexError:
		pass
	try:
		return obj.get(key, default)
	except AttributeError:
		pass
	return getattr(obj, key, default)


def _safe_unbound_value(value: str) -> str:
	"""Reject values that could break Unbound config syntax."""
	if any(c in value for c in ('"', "\n", "\r", "\x00")):
		raise ValueError(f"Unsafe value for Unbound config: {value!r}")
	return value


def _normalize_client_scope(value: str) -> str:
	"""Normalize and validate client scope as IP network."""
	raw = _safe_unbound_value(value.strip())
	# An IPv6 zone id may contain spaces and further directives.
	if "%" in raw:
		raise ValueError(f"invalid client scope: {value!r}")
	try:
		return str(ipaddress.ip_network(raw, strict=False))
	except ValueError as exc:
		raise ValueError(f"invalid client scope: {value!r}") from exc


def _normalize_unbound_tag(tag: str) -> str:
	"""Validate and normalize unbound tag identifiers."""
	value = _safe_unbound_value(str(tag).strip())
	if not value or any(c.isspace() for c in value):
		raise ValueError(f"invalid unbound tag: {tag!r}")
	return value


def _quote_unbound_path(path: Path) -> str:
	"""Return a safely quoted absolute path for unbound include directives."""
	return f'"{_safe_unbound_value(str(path))}"'


def _normalize_peer_host_network(value: str) -> str:
	"""Normalize peer address and require host routes only (/32 or /128)."""
	if "%" in value:
		raise ValueError(f"peer address must not contain a zone id: {value!r}")
	network = ipaddress.ip_network(value.strip(), strict=False)
	expected_prefix = 32 if network.version == 4 else 128
	if network.prefixlen != expected_prefix:
		raise ValueError(f"peer address must be host route /{expected_prefix}: {value!r}")
	return str(network)


def _normalize_listen_ips(
	*,
	listen_addr: str,
	listen_addrs_ipv4: list[str] | None,
	listen_addrs_ipv6: list[str] | None,
) -> list[str]:
	"""Validate and return all listen IPs; fail closed when none are valid."""
	addresses: list[str] = []

	for raw in listen_addrs_ipv4 or []:
		try:
			parsed = ipaddress.ip_address(raw.strip())
			if parsed.version != 4:
				raise ValueError
			addresses.append(str(parsed))
		except ValueError:
			_log.warning("DNS_CONFIG invalid IPv4 listen address %r, skipping", raw)

	for raw in listen_addrs_ipv6 or []:
		try:
			parsed = ipaddress.ip_address(raw.strip())
			if parsed.version != 6:
				raise ValueError
			addresses.append(str(parsed))
		except ValueError:
			_log.warning("DNS_CONFIG invalid IPv6 listen address %r, skipping", raw)

	if addresses:
		return addresses

	if listen_addr in ("0.0.0.0", "127.0.0.1"):  # noqa: S104  (comparing a configured value, not binding)
		raise ValueError("No valid DNS listen address configured")

	try:
		parsed = ipaddress.ip_address(listen_addr)
	except ValueError as exc:
		raise ValueError(f"Invalid listen address: {listen_addr!r}") from exc

	return [str(parsed)]


def _ensure_unbound_readable(path: Path) -> None:
	"""Make a generated policy file root-owned and only readable by unbound.

	These are the resolver's policy inputs (blocklist, client rules, peer tags,
	local-data, unbound.conf). Keeping them root-owned 0640 (root:unbound) lets
	the daemon read but not rewrite its own policy on the next reload, so a
	compromise of the restricted unbound account cannot persistently rewrite
	blocklists or overrides. Best-effort on a non-root dev box: fall back to a
	group-only chown and then to the mode change alone, never crashing config
	generation. The query log, which the daemon must write, does not flow
	through this helper.
	"""
	try:
		path.chmod(0o640)
	except OSError as exc:
		_log.debug("Could not set mode on %s: %s", path, exc)
		return
	try:
		shutil.chown(path, user="root", group="unbound")
	except (OSError, LookupError) as exc:
		_log.debug("Could not set root:unbound owner on %s: %s", path, exc)
		with contextlib.suppress(OSError, LookupError):
			shutil.chown(path, group="unbound")


def _auto_num_threads() -> int:
	"""Choose a sane default thread count.

	Capped at 8 — higher counts add lock contention in typical
	WireGuard-gateway workloads with <1000 clients.
	"""
	cpu = os.cpu_count() or 1
	return max(1, min(cpu, 8))


def _auto_cache_sizes() -> tuple[str, str]:
	"""Choose msg/rrset cache sizes based on memory."""
	mem_mb = _read_total_memory_mb()
	if mem_mb is None:
		return ("32m", "64m")
	if mem_mb < 1024:
		return ("16m", "32m")
	if mem_mb < 2048:
		return ("32m", "64m")
	return ("64m", "128m")


def _slabs_for_threads(num_threads: int) -> int:
	"""Return a power-of-two slab count aligned to worker threads."""
	if num_threads <= 1:
		return 1
	slabs = 1
	while slabs < num_threads:
		slabs <<= 1
	return slabs


def is_dnssec_available() -> bool:
	"""Return True if Unbound root trust anchor exists on disk."""
	return DNSSEC_ROOT_KEY.exists()


def _normalize_hostname(hostname: str) -> str:
	"""Validate and normalize a hostname to ASCII (IDNA)."""
	value = hostname.strip().strip(".").lower()
	if not value:
		raise ValueError("hostname is required")
	try:
		ascii_host = value.encode("idna").decode("ascii")
	except UnicodeError as exc:
		raise ValueError(f"invalid hostname: {hostname!r}") from exc
	if len(ascii_host) > 253:
		raise ValueError(f"hostname too long: {hostname!r}")
	for label in ascii_host.split("."):
		if not HOST_LABEL_RE.fullmatch(label):
			raise ValueError(f"invalid hostname label: {label!r}")
		if label.startswith("-") or label.endswith("-"):
			raise ValueError(f"invalid hostname label: {label!r}")
	return ascii_host


def _validate_upstream_dot(addr: str) -> str:
	"""Validate one DoT upstream address and normalize to ip@port#hostname."""
	addr = addr.strip()
	if "\n" in addr or "\r" in addr or "\x00" in addr:
		raise ValueError(f"upstream address contains control characters: {addr!r}")
	match = UPSTREAM_ADDR_RE.fullmatch(addr)
	if not match:
		raise ValueError("expected format <ip>@<port>#<hostname>")
	ip_part = match.group(1).strip()
	port_part = match.group(2)
	hostname_part = match.group(3).strip()
	# ipaddress.ip_address validates strictly (rejects garbage)
	normalized_ip = str(ipaddress.ip_address(ip_part))
	port = int(port_part) if port_part else 853
	if not 1 <= port <= 65535:
		raise ValueError(f"invalid port: {port}")
	hostname = _normalize_hostname(hostname_part)
	return f"{normalized_ip}@{port}#{hostname}"


# ---------------------------------------------------------------------------
# Configuration Generation
# ---------------------------------------------------------------------------


def _resolve_upstream(upstream_dns: list[str] | None) -> list[str]:
	"""Validate and return upstream DoT addresses."""
	upstream = upstream_dns if upstream_dns is not None else _DEFAULT_UPSTREAM_DOT[:]
	valid: list[str] = []
	invalid: list[str] = []
	for raw_addr in upstream:
		addr = raw_addr.strip()
		if not addr:
			continue
		try:
			valid.append(_validate_upstream_dot(addr))
		except Exception:
			invalid.append(addr)
			_log.warning("DNS_CONFIG upstream %r dropped (invalid DoT format)", addr)

	if valid:
		return valid

	if invalid:
		raise ValueError(f"All upstream DNS entries invalid: {invalid}")

	if upstream_dns is not None:
		raise ValueError("No upstream DNS entries configured")

	return [_validate_upstream_dot(addr) for addr in _DEFAULT_UPSTREAM_DOT]


def generate_config(
	listen_addr: str = "127.0.0.1",
	listen_port: int = 53,
	enable_logging: bool = False,
	upstream_dns: list[str] | None = None,
	enable_blocklist: bool = True,
	enable_dnssec: bool = True,
	cache_min_ttl: int = 60,
	listen_addrs_ipv6: list[str] | None = None,
	listen_addrs_ipv4: list[str] | None = None,
) -> str:
	"""Generate unbound.conf content.

	Args:
		listen_addr: Single IPv4 address (legacy, use listen_addrs_ipv4 instead).
		listen_addrs_ipv4: List of IPv4 addresses to listen on.
		                   If provided, overrides listen_addr.
		                   Example: ["127.0.0.1", "10.20.0.1"] for WireGuard-only binding.
		cache_min_ttl: Minimum TTL for cached entries. Some CDNs use low TTLs
		              for fast failover; override with care.
		listen_addrs_ipv6: Optional list of IPv6 addresses to listen on
		                   (e.g., interface gateway addresses for dual-stack peers).
		listen_port: UDP/TCP port Unbound binds to (1-65535).
		enable_logging: Emit the reply-tagged query log the ingestion parser reads.
		upstream_dns: DoT upstreams ("ip@port#hostname"); the built-in defaults are used when None.
		enable_blocklist: Include the generated blocklist file.
		enable_dnssec: Request validation; the trust anchor is only written when root.key also exists.
	"""
	listen_ips = _normalize_listen_ips(
		listen_addr=listen_addr,
		listen_addrs_ipv4=listen_addrs_ipv4,
		listen_addrs_ipv6=listen_addrs_ipv6,
	)
	if not isinstance(listen_port, int):
		raise TypeError(f"listen_port must be int, got {type(listen_port).__name__}")
	if not 1 <= listen_port <= 65535:
		raise ValueError(f"Invalid listen port: {listen_port!r}")
	try:
		cache_min_ttl_num = int(cache_min_ttl)
	except (TypeError, ValueError) as exc:
		raise ValueError(f"cache_min_ttl must be an integer: {cache_min_ttl!r}") from exc
	if not 0 <= cache_min_ttl_num <= 86400:
		raise ValueError(f"cache_min_ttl out of range: {cache_min_ttl_num}")

	upstream = _resolve_upstream(upstream_dns)

	dnssec_available = is_dnssec_available() and enable_dnssec
	num_threads = _auto_num_threads()
	slabs = _slabs_for_threads(num_threads)
	msg_cache_size, rrset_cache_size = _auto_cache_sizes()

	# Build interface lines (IPv4 and/or IPv6)
	# NOTE: Do NOT bind to 127.0.0.1 to avoid conflicts with host DNS
	# in Docker host network mode. Container DNS is configured via resolv.conf.
	interface_lines = [f"    interface: {addr}" for addr in listen_ips]
	interface_block = "\n".join(interface_lines)

	blocklist_tags = [_normalize_unbound_tag(tag) for tag in (*BLOCKLIST_REGISTRY.keys(), CUSTOM_RULES_TAG)]
	define_tags = " ".join(blocklist_tags)
	peer_tags_include = _quote_unbound_path(UNBOUND_CONF_DIR / "peer-tags.conf")
	blocklist_include = _quote_unbound_path(get_blocklist_file())
	custom_rules_include = _quote_unbound_path(get_custom_client_rules_file())
	local_data_include = _quote_unbound_path(get_local_data_file())

	conf = f"""# WireBuddy Unbound Configuration
# Auto-generated – do not edit manually

server:
{interface_block}
    port: {listen_port}

    # Access control – only allow private/internal networks
    access-control: 127.0.0.0/8 allow
    access-control: 10.0.0.0/8 allow
    access-control: 172.16.0.0/12 allow
    access-control: 192.168.0.0/16 allow
    access-control: ::1/128 allow
    access-control: fc00::/7 allow
    do-ip6: yes
    prefer-ip6: no

    # Blocklist tags for per-peer filtering
	define-tag: "{define_tags}"

    # Per-peer tag assignments (generated separately)
	include: {peer_tags_include}

    # Performance
    num-threads: {num_threads}
    msg-cache-slabs: {slabs}
    rrset-cache-slabs: {slabs}
    infra-cache-slabs: {slabs}
    key-cache-slabs: {slabs}
    msg-cache-size: {msg_cache_size}
    rrset-cache-size: {rrset_cache_size}
    cache-min-ttl: {cache_min_ttl_num}
    cache-max-ttl: 86400
    prefetch: yes
    prefetch-key: yes
    so-reuseport: yes
    msg-buffer-size: 65552
    outgoing-num-tcp: 25
    incoming-num-tcp: 25

    # Upstream server selection (round-robin with failover)
    # infra-host-ttl: how long to remember server RTT/status
    # infra-cache-min-rtt: minimum jitter for RTT-based selection (enables load distribution)
    # infra-lame-ttl: how long to avoid a non-responding/timeout server
    infra-host-ttl: 300
    infra-cache-min-rtt: 50
    infra-lame-ttl: 120

    # Privacy & Security
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    aggressive-nsec: {"yes" if dnssec_available else "no"}
    harden-glue: yes
    harden-dnssec-stripped: {"yes" if dnssec_available else "no"}
    harden-referral-path: yes
    use-caps-for-id: yes

    # TLS upstream
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
    username: "unbound"
    chroot: ""
    pidfile: /var/run/unbound.pid
"""

	# Add DNSSEC trust anchor only if enabled and root.key exists
	if dnssec_available:
		conf += """
    # DNSSEC
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
"""

	if enable_logging:
		conf += """
    # Query logging
    use-syslog: no
	# The ingestion parser consumes reply-tagged lines only. Keep query logging off
	# to avoid duplicate events and enable explicit reply tagging for stable parsing.
	log-queries: no
	log-replies: yes
	log-tag-queryreply: yes
    logfile: /var/log/unbound/queries.log
    log-time-ascii: no
	verbosity: 1
"""

	if enable_blocklist:
		conf += f"""
    # Ad-blocking
	include: {blocklist_include}
"""

	conf += f"""
    # Client-specific custom DNS overrides
	include: {custom_rules_include}

    # Split-DNS local-data overrides (auto-generated from WG interfaces)
	include: {local_data_include}
"""

	conf += """
# Upstream DNS (round-robin with automatic failover)
# Queries distributed across servers based on RTT; timeout servers avoided for infra-lame-ttl
forward-zone:
    name: "."
    forward-tls-upstream: yes
"""
	for dns in upstream:
		conf += f"    forward-addr: {dns}\n"

	return conf + "\n"


def get_interface_ipv4_gateways(interfaces: Sequence[Any]) -> list[str]:
	"""Extract unique IPv4 gateway addresses from interface rows.

	Accepts dicts, dataclass instances or sqlite3.Row objects with an
	'address' field. Invalid values are logged and skipped; order is preserved.
	"""
	ipv4_addrs: list[str] = []
	for iface in interfaces:
		addr4 = _get_field(iface, "address")
		if not addr4:
			continue
		raw_ip = str(addr4).split("/", 1)[0].strip()
		try:
			ip = ipaddress.ip_address(raw_ip)
		except ValueError:
			_log.warning("Ignoring invalid interface IPv4 address: %r", addr4)
			continue
		if ip.version != 4:
			continue
		ip4 = str(ip)
		if ip4 not in ipv4_addrs:
			ipv4_addrs.append(ip4)
	return ipv4_addrs


def get_interface_ipv6_gateways(interfaces: Sequence[Any]) -> list[str]:
	"""Extract IPv6 gateway addresses from interface rows.

	Accepts dicts, dataclass instances or sqlite3.Row objects.

	Args:
		interfaces: Sequence of interface objects with 'address6' field.

	Returns:
		List of valid IPv6 gateway addresses (e.g., ['fd13:13:13::1']).
	"""
	ipv6_addrs: list[str] = []
	for iface in interfaces:
		addr6 = _get_field(iface, "address6")
		if not addr6:
			continue
		try:
			v6_iface = ipaddress.ip_interface(str(addr6).strip())
			if v6_iface.version != 6:
				_log.debug("Skipping non-IPv6 value in 'address6' field: %r", addr6)
				continue
			ipv6_addrs.append(str(v6_iface.ip))
		except ValueError:
			_log.debug("Invalid IPv6 interface address: %r", addr6)
	return ipv6_addrs


def write_config(**kwargs) -> None:
	"""Write unbound.conf to disk."""
	content = generate_config(**kwargs)

	UNBOUND_CONF_DIR.mkdir(parents=True, exist_ok=True)
	QUERY_LOG.parent.mkdir(parents=True, exist_ok=True)
	UNBOUND_PID_FILE.parent.mkdir(parents=True, exist_ok=True)
	QUERY_LOG.touch(exist_ok=True)

	# Fix permissions: unbound runs as 'unbound' user and needs to write logs
	try:
		shutil.chown(QUERY_LOG, user="unbound", group="unbound")
		shutil.chown(QUERY_LOG.parent, user="unbound", group="unbound")
	except (OSError, LookupError) as exc:
		_log.debug("Could not chown query log to unbound user: %s", exc)

	# Ensure blocklist file exists (even if empty) so config include doesn't fail
	blocklist_path = get_blocklist_file()
	if not blocklist_path.exists():
		atomic_write_text(blocklist_path, "# Empty blocklist - will be populated on update\n")
	_ensure_unbound_readable(blocklist_path)

	# Ensure custom client rule override file exists (even if empty)
	custom_client_rules_path = get_custom_client_rules_file()
	if not custom_client_rules_path.exists():
		atomic_write_text(custom_client_rules_path, "# Client-specific custom DNS overrides - auto-generated\n")
	_ensure_unbound_readable(custom_client_rules_path)

	# Ensure peer-tags.conf exists (even if empty)
	peer_tags_path = UNBOUND_CONF_DIR / "peer-tags.conf"
	if not peer_tags_path.exists():
		atomic_write_text(peer_tags_path, "# Per-peer blocklist tags - auto-generated\n")
	_ensure_unbound_readable(peer_tags_path)

	# Ensure local-data.conf exists (even if empty)
	local_data_path = get_local_data_file()
	if not local_data_path.exists():
		atomic_write_text(local_data_path, "# Split-DNS local-data overrides - auto-generated\n")
	_ensure_unbound_readable(local_data_path)

	atomic_write_text(UNBOUND_CONF, content)
	_ensure_unbound_readable(UNBOUND_CONF)
	_log.info("DNS_CONFIG written to %s", UNBOUND_CONF)


def write_custom_client_rules(rules: list[ParsedRule]) -> None:
	"""Generate client-specific local-zone overrides from custom rules.

	Rules with ``client_scope`` are emitted into a dedicated include file.
	Supported scoped targets: exact domain rules only.
	"""
	from .custom_rules import RuleAction, resolve_effective_action

	UNBOUND_CONF_DIR.mkdir(parents=True, exist_ok=True)
	path = get_custom_client_rules_file()

	# Candidate (client_cidr, domain) overrides come from client-scoped exact
	# rules — the only ones Unbound can express as a local-zone-override.
	candidates: dict[tuple[str, str], str] = {}
	for rule in rules:
		if rule.client_scope is None or rule.domain is None:
			continue
		try:
			client_scope = _normalize_client_scope(str(rule.client_scope))
			domain = _safe_unbound_value(_normalize_hostname(str(rule.domain)))
		except ValueError as exc:
			_log.warning("DNS_CUSTOM_CLIENT_RULES dropped unsafe rule: %s", exc)
			continue
		candidates[(client_scope, domain)] = str(rule.domain)

	# Resolve each candidate through the shared precedence function against the
	# FULL rule set, so a global (or overlapping-network) ALLOW suppresses a
	# client BLOCK: emitting always_nxdomain anyway would make the resolver
	# refuse a domain the parser reports as allowed. Using the scope network's
	# own address as the representative client IP keeps containment correct for
	# a /32 block inside a /24 (or global) ALLOW.
	effective: dict[tuple[str, str], str] = {}
	for (client_scope, domain), raw_domain in candidates.items():
		try:
			representative_ip = str(ipaddress.ip_network(client_scope, strict=False).network_address)
		except ValueError:
			continue
		action = resolve_effective_action(raw_domain, representative_ip, rules)
		if action == RuleAction.ALLOW:
			effective[(client_scope, domain)] = "allow"
		elif action == RuleAction.BLOCK:
			effective[(client_scope, domain)] = "block"

	# Domains that require a baseline transparent local-zone for block overrides
	block_domains = sorted({domain for (_, domain), action in effective.items() if action == "block"})

	lines = [
		"# Client-specific custom DNS overrides",
		f"# Auto-generated – {datetime.now(UTC).isoformat()}",
		"# Do not edit manually",
		"",
	]

	lines.extend(f'    local-zone: "{domain}." transparent' for domain in block_domains)

	for (client_cidr, domain), action in sorted(effective.items()):
		override_action = "always_nxdomain" if action == "block" else "transparent"
		lines.append(f'    local-zone-override: "{domain}." {client_cidr} {override_action}')

	if len(lines) == 4:
		lines.append("# (none)")

	atomic_write_text(path, "\n".join(lines) + "\n")
	_ensure_unbound_readable(path)
	_log.info("DNS_CUSTOM_CLIENT_RULES wrote %d overrides to %s", len(effective), path)


def write_peer_tags(peers: list[dict]) -> None:
	"""Generate peer-tags.conf for per-peer blocklist filtering.

	Args:
		peers: List of peer dicts with 'peer_address' and 'blocklist_ids' keys.
		       peer_address: e.g., "10.13.13.2/32, fd13:13:13::2/128"
		       blocklist_ids: list of enabled blocklist IDs, or None for all
	"""
	UNBOUND_CONF_DIR.mkdir(parents=True, exist_ok=True)
	peer_tags_path = UNBOUND_CONF_DIR / "peer-tags.conf"

	all_tags = [_normalize_unbound_tag(tag) for tag in (*BLOCKLIST_REGISTRY.keys(), CUSTOM_RULES_TAG)]
	lines = [
		"# Per-peer blocklist tag assignments",
		f"# Auto-generated – {datetime.now(UTC).isoformat()}",
		"# IMPORTANT: This file MUST be included inside the server: block",
		"",
	]
	entry_count = 0

	for peer in peers:
		peer_address = peer.get("peer_address")
		use_adblocker = peer.get("use_adblocker", True)
		blocklist_ids = peer.get("blocklist_ids")

		if not peer_address or not use_adblocker:
			continue

		# Determine which tags this peer should have
		if blocklist_ids is None:
			# None = all blocklists enabled
			tags = all_tags
		else:
			# Filter to only valid tags
			tags = []
			for bid in blocklist_ids:
				try:
					normalized = _normalize_unbound_tag(str(bid))
				except ValueError:
					continue
				if normalized in BLOCKLIST_REGISTRY:
					tags.append(normalized)
			if CUSTOM_RULES_TAG not in tags:
				tags.append(CUSTOM_RULES_TAG)

		if not tags:
			continue

		# Parse peer_address (may contain multiple addresses: "10.x.x.x/32, fd13::x/128")
		for addr_part in peer_address.split(","):
			addr = addr_part.strip()
			if not addr:
				continue
			try:
				network = _normalize_peer_host_network(addr)
			except ValueError:
				_log.warning("DNS_PEER_TAGS invalid peer host address %r, skipping", addr)
				continue
			lines.append(f'    access-control-tag: {network} "{" ".join(tags)}"')
			entry_count += 1

	atomic_write_text(peer_tags_path, "\n".join(lines) + "\n")
	_ensure_unbound_readable(peer_tags_path)
	_log.info("DNS_PEER_TAGS written %d entries to %s", entry_count, peer_tags_path)


def write_local_data_overrides(interfaces: Sequence[Any], fqdn: str | None) -> int:
	"""Generate local-data overrides for split-DNS (VPN endpoint → internal IP).

	When a WireGuard client resolves the VPN endpoint (e.g., vpn.example.com),
	this override returns the internal WireGuard gateway address instead of
	the public IP, enabling access to /status and other internal services
	through the tunnel.

	Args:
		interfaces: Sequence of interface objects with 'address' and 'address6' fields.
		fqdn: The public FQDN of the WireGuard server (e.g., "vpn.example.com").

	Returns:
		Number of local-data records written.
	"""
	UNBOUND_CONF_DIR.mkdir(parents=True, exist_ok=True)
	path = get_local_data_file()

	lines = [
		"# Split-DNS local-data overrides",
		f"# Auto-generated – {datetime.now(UTC).isoformat()}",
		"# Maps public FQDN to internal WireGuard addresses for VPN clients",
		"",
	]

	record_count = 0
	fqdn_clean = (fqdn or "").strip().rstrip(".")

	if not fqdn_clean:
		lines.append("# No wg_fqdn configured - no overrides generated")
		atomic_write_text(path, "\n".join(lines) + "\n")
		_ensure_unbound_readable(path)
		_log.debug("DNS_LOCAL_DATA no fqdn configured, wrote empty file to %s", path)
		return 0

	# Validate FQDN format (basic check)
	if not all(HOST_LABEL_RE.fullmatch(label) for label in fqdn_clean.split(".")):
		lines.append(f"# Invalid FQDN format: {fqdn_clean!r}")
		atomic_write_text(path, "\n".join(lines) + "\n")
		_ensure_unbound_readable(path)
		_log.warning("DNS_LOCAL_DATA invalid fqdn %r, wrote empty file", fqdn_clean)
		return 0

	try:
		fqdn_clean = _safe_unbound_value(_normalize_hostname(fqdn_clean))
	except ValueError:
		lines.append(f"# Unsafe or invalid FQDN format: {fqdn_clean!r}")
		atomic_write_text(path, "\n".join(lines) + "\n")
		_ensure_unbound_readable(path)
		_log.warning("DNS_LOCAL_DATA unsafe fqdn %r, wrote empty file", fqdn_clean)
		return 0

	# Collect gateway IPs from all enabled interfaces
	ipv4_gateways: list[str] = []
	ipv6_gateways: list[str] = []

	for iface in interfaces:
		# Skip disabled interfaces
		is_enabled = _get_field(iface, "is_enabled", True)
		if not is_enabled:
			continue

		# Extract IPv4 gateway. Family is checked explicitly: ip_interface()
		# parses IPv6 literals just as happily as IPv4 ones, and the "address"
		# field is not itself family-constrained at the DB layer — a stray
		# IPv6 value here must not end up emitted as an "A" record below.
		addr4 = _get_field(iface, "address")
		if addr4:
			try:
				v4_iface = ipaddress.ip_interface(str(addr4).strip())
				if v4_iface.version == 4:
					ipv4_gateways.append(str(v4_iface.ip))
				else:
					_log.warning("DNS_LOCAL_DATA 'address' field holds an IPv6 value, skipping: %r", addr4)
			except ValueError:
				pass

		# Extract IPv6 gateway (same family check, mirrored).
		addr6 = _get_field(iface, "address6")
		if addr6:
			try:
				v6_iface = ipaddress.ip_interface(str(addr6).strip())
				if v6_iface.version == 6:
					ipv6_gateways.append(str(v6_iface.ip))
				else:
					_log.warning("DNS_LOCAL_DATA 'address6' field holds an IPv4 value, skipping: %r", addr6)
			except ValueError:
				pass

	# Generate local-data entries (use first gateway of each type)
	if ipv4_gateways:
		lines.append(f'    local-data: "{fqdn_clean}. A {ipv4_gateways[0]}"')
		record_count += 1

	if ipv6_gateways:
		lines.append(f'    local-data: "{fqdn_clean}. AAAA {ipv6_gateways[0]}"')
		record_count += 1

	if record_count == 0:
		lines.append("# No interface addresses found - no overrides generated")

	atomic_write_text(path, "\n".join(lines) + "\n")
	_ensure_unbound_readable(path)
	_log.debug("DNS_LOCAL_DATA wrote %d records for %s to %s", record_count, fqdn_clean, path)
	return record_count


__all__ = [
	"generate_config",
	"get_interface_ipv4_gateways",
	"get_interface_ipv6_gateways",
	"is_dnssec_available",
	"write_config",
	"write_custom_client_rules",
	"write_local_data_overrides",
	"write_peer_tags",
]
