#!/usr/bin/env python3
#
# app/node/wg_manager.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""WireGuard configuration management for remote nodes.

Applies configuration diffs received from the master: creates/removes
interfaces and adds/removes peers.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
import ipaddress
import logging
import os
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..utils.binaries import first_executable
from ..utils.fs import fsync_dir

__all__ = [
	"apply_config",
	"get_wg_dump",
	"shutdown_all_interfaces",
]

_log = logging.getLogger(__name__)

WG_CONFIG_DIR = Path("/etc/wireguard")
_MANAGED_HEADER = "# Managed by WireBuddy Node Daemon - do not edit manually"
_APPLIED_DIRNAME = ".applied"
_INTERFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,14}$")
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
# Unanchored variant for redacting keys embedded in command lines / error messages.
_WG_KEY_EMBEDDED_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=")
# Strict hostname: labels of alnum+hyphen, no leading/trailing hyphen, max 253 chars
_HOSTNAME_RE = re.compile(
	r"^(?=.{1,253}$)(?!-)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
	r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
_LOCK_PATH = Path("/run/wirebuddy_wg.lock")

# Input size limits to prevent DoS via oversized config payloads
_MAX_INTERFACES = 32
_MAX_PEERS_PER_INTERFACE = 512
_MAX_CSV_ITEMS = 64  # For allowed_ips, addresses, etc.

# Tuned timeouts for different WireGuard operations
_TIMEOUT_WG_SHOW = 5
_TIMEOUT_WG_SET = 15
_TIMEOUT_WG_QUICK = 30
_LOCK_TIMEOUT = 60  # Seconds to wait for file lock acquisition
_LOCK_RETRY_INTERVAL = 0.2

# The node daemon runs as root. Resolving privileged tools via a bare name
# (relying on $PATH) means a writable PATH entry could substitute a
# malicious binary for `ip`, `wg`, `wg-quick`, `sysctl`, `iptables` or
# `ip6tables` - root code execution. Every privileged tool is therefore
# resolved once, at import time, to a fixed absolute path. `wg-quick` also
# runs the `PostUp`/`PostDown` hooks below through a shell as root, so those
# hooks must reference the same absolute paths rather than bare names.
#
# Candidates stay local: app/main.py's helper falls back to a bare name,
# whereas the node daemon must fail fast.
_TRUSTED_BIN_CANDIDATES: dict[str, tuple[Path, ...]] = {
	"ip": (Path("/usr/sbin/ip"), Path("/sbin/ip"), Path("/usr/bin/ip"), Path("/bin/ip")),
	"wg": (Path("/usr/bin/wg"), Path("/bin/wg"), Path("/usr/sbin/wg"), Path("/sbin/wg")),
	"wg-quick": (
		Path("/usr/bin/wg-quick"),
		Path("/bin/wg-quick"),
		Path("/usr/sbin/wg-quick"),
		Path("/sbin/wg-quick"),
	),
	"sysctl": (Path("/usr/sbin/sysctl"), Path("/sbin/sysctl"), Path("/usr/bin/sysctl")),
	"iptables": (
		Path("/usr/sbin/iptables"),
		Path("/sbin/iptables"),
		Path("/usr/bin/iptables"),
		Path("/bin/iptables"),
	),
	"ip6tables": (
		Path("/usr/sbin/ip6tables"),
		Path("/sbin/ip6tables"),
		Path("/usr/bin/ip6tables"),
		Path("/bin/ip6tables"),
	),
}


def _resolve_trusted_binary(name: str) -> str:
	"""Resolve a privileged tool to a fixed absolute path.

	Raises immediately at import time if the tool is missing so the node
	daemon fails fast instead of silently falling back to $PATH lookup.
	"""
	resolved = first_executable(_TRUSTED_BIN_CANDIDATES[name])
	if resolved is not None:
		return resolved
	raise RuntimeError(f"Required binary '{name}' not found in any trusted location")


_IP_BIN = _resolve_trusted_binary("ip")
_WG_BIN = _resolve_trusted_binary("wg")
_WG_QUICK_BIN = _resolve_trusted_binary("wg-quick")
_SYSCTL_BIN = _resolve_trusted_binary("sysctl")
_IPTABLES_BIN = _resolve_trusted_binary("iptables")
_IP6TABLES_BIN = _resolve_trusted_binary("ip6tables")


@dataclass(slots=True, frozen=True)
class InterfaceConfig:
	name: str
	private_key: str
	address: str
	address6: str | None
	listen_port: int


@dataclass(slots=True, frozen=True)
class PeerConfig:
	interface: str
	public_key: str
	preshared_key: str | None
	peer_address: str
	endpoint: str | None = None
	persistent_keepalive: int | None = None


@dataclass(slots=True, frozen=True)
class PeerState:
	allowed_ips: str
	endpoint: str | None
	preshared_key: str | None
	persistent_keepalive: int | None


def _redact_keys(text: str) -> str:
	"""Truncate WireGuard keys in error messages to first 8 chars."""
	return _WG_KEY_EMBEDDED_RE.sub(lambda m: m.group()[:8] + "...", text)


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
	"""Run a command without a shell and return (returncode, stdout, stderr)."""
	try:
		result = subprocess.run(
			cmd,
			capture_output=True,
			text=True,
			encoding="utf-8",
			errors="replace",
			timeout=timeout,
			check=False,
		)
		return result.returncode, result.stdout, _redact_keys(result.stderr)
	except subprocess.TimeoutExpired:
		_log.error("Command timed out: %s", _redact_keys(str(cmd)))
		return -1, "", "timeout"
	except FileNotFoundError:
		_log.error("Command not found: %s", cmd[0])
		return -1, "", f"command not found: {cmd[0]}"


def _run_checked(cmd: list[str], timeout: int = 30) -> tuple[str, str]:
	"""Run a command and raise when it fails (keys redacted in errors)."""
	code, stdout, stderr = _run(cmd, timeout=timeout)
	if code != 0:
		err = stderr.strip() or stdout.strip() or f"exit code {code}"
		redacted_cmd = _redact_keys(" ".join(cmd))
		raise RuntimeError(f"Command failed ({redacted_cmd}): {err}")
	return stdout, stderr


def _sanitize_config_value(key: str, value: Any) -> str:
	"""Reject control characters that would break config file structure."""
	text = str(value).strip() if value is not None else ""
	if not text:
		raise ValueError(f"Missing required value for {key!r}")
	if any(ch in text for ch in ("\n", "\r", "\x00")):
		raise ValueError(f"Unsafe control character in {key!r}")
	return text


def _validate_interface_name(name: Any) -> str:
	"""Validate Linux interface naming constraints."""
	value = _sanitize_config_value("name", name)
	if _INTERFACE_RE.fullmatch(value) is None:
		raise ValueError(f"Invalid interface name: {value!r}")
	return value


def _validate_wg_key(key: Any, *, field_name: str) -> str:
	"""Validate WireGuard base64 key format."""
	value = _sanitize_config_value(field_name, key)
	if _WG_KEY_RE.fullmatch(value) is None:
		raise ValueError(f"Invalid WireGuard key for {field_name!r}")
	try:
		decoded = base64.b64decode(value, validate=True)
	except binascii.Error as exc:
		raise ValueError(f"Invalid WireGuard key encoding for {field_name!r}") from exc
	if len(decoded) != 32:
		raise ValueError(f"Invalid WireGuard key length for {field_name!r}")
	return value


def _normalize_csv(value: Any, *, field_name: str) -> list[str]:
	"""Split and validate comma-separated config values."""
	text = _sanitize_config_value(field_name, value)
	items = [item.strip() for item in text.split(",") if item.strip()]
	if not items:
		raise ValueError(f"{field_name!r} must not be empty")
	items = list(dict.fromkeys(items))
	if len(items) > _MAX_CSV_ITEMS:
		raise ValueError(f"{field_name!r} exceeds maximum of {_MAX_CSV_ITEMS} items")
	return items


def _validate_interface_addresses(value: Any, *, field_name: str) -> str:
	"""Validate interface address list (IPv4/IPv6 interface notation)."""
	items = _normalize_csv(value, field_name=field_name)
	normalized: list[str] = []
	for item in items:
		try:
			normalized.append(str(ipaddress.ip_interface(item)))
		except ValueError as exc:
			raise ValueError(f"Invalid address in {field_name!r}: {item!r}") from exc
	return ", ".join(normalized)


def _validate_peer_allowed_ips(value: Any, *, field_name: str) -> str:
	"""Validate peer tunnel addresses used as server-side allowed-ips."""
	items = _normalize_csv(value, field_name=field_name)
	normalized: list[str] = []
	for item in items:
		try:
			iface = ipaddress.ip_interface(item)
		except ValueError as exc:
			raise ValueError(f"Invalid allowed-ips entry in {field_name!r}: {item!r}") from exc
		if iface.network.num_addresses != 1:
			raise ValueError(f"Peer allowed-ips must be a host route, got {item!r}")
		normalized.append(str(iface))
	return ", ".join(normalized)


def _validate_port(value: Any, *, field_name: str) -> int:
	"""Validate TCP/UDP port range."""
	try:
		port = int(value)
	except (TypeError, ValueError) as exc:
		raise ValueError(f"Invalid integer for {field_name!r}: {value!r}") from exc
	if not (1 <= port <= 65535):
		raise ValueError(f"Port out of range for {field_name!r}: {port}")
	return port


def _validate_endpoint(value: Any, *, field_name: str) -> str:
	"""Validate WireGuard endpoint format (host:port or [ipv6]:port)."""
	text = _sanitize_config_value(field_name, value)

	if text.startswith("["):
		if "]:" not in text:
			raise ValueError(f"Malformed IPv6 endpoint for {field_name!r}: {text!r}")
		host_part, port_str = text.rsplit("]:", 1)
		host_part = host_part[1:]
		try:
			ipaddress.IPv6Address(host_part)
		except ValueError as exc:
			raise ValueError(f"Invalid IPv6 address in endpoint for {field_name!r}: {text!r}") from exc
	else:
		if ":" not in text:
			raise ValueError(f"Malformed endpoint for {field_name!r}: {text!r}")
		host_part, port_str = text.rsplit(":", 1)
		try:
			ipaddress.IPv4Address(host_part)
		except ValueError:
			if not _HOSTNAME_RE.fullmatch(host_part):
				raise ValueError(f"Invalid host in endpoint for {field_name!r}: {host_part!r}") from None
			try:
				host_ascii = host_part.encode("idna").decode("ascii")
			except UnicodeError as exc:
				raise ValueError(f"Invalid IDNA hostname in endpoint for {field_name!r}: {host_part!r}") from exc
			if host_ascii.rsplit(".", 1)[-1].isdigit():
				raise ValueError(f"Invalid numeric-only TLD in endpoint for {field_name!r}: {host_part!r}")

	_validate_port(port_str, field_name=f"{field_name} port")
	return text


def _open_lock_file() -> int:
	"""Open the lock file securely and validate that it is a regular file."""
	flags = os.O_CREAT | os.O_RDWR
	flags |= getattr(os, "O_CLOEXEC", 0)
	flags |= getattr(os, "O_NOFOLLOW", 0)
	lock_fd = os.open(str(_LOCK_PATH), flags, 0o600)
	try:
		st = os.fstat(lock_fd)
		if not stat.S_ISREG(st.st_mode):
			raise RuntimeError("WireGuard lock path is not a regular file")
		os.fchmod(lock_fd, 0o600)
		return lock_fd
	except Exception:
		os.close(lock_fd)
		raise


def _validate_interface_config(raw: dict[str, Any]) -> InterfaceConfig:
	name = _validate_interface_name(raw.get("name"))
	return InterfaceConfig(
		name=name,
		private_key=_validate_wg_key(raw.get("private_key"), field_name="private_key"),
		address=_validate_interface_addresses(raw.get("address"), field_name="address"),
		address6=_validate_interface_addresses(raw.get("address6"), field_name="address6") if raw.get("address6") else None,
		listen_port=_validate_port(raw.get("listen_port"), field_name="listen_port"),
	)


def _validate_peer_config(raw: dict[str, Any], valid_ifaces: set[str], is_master: bool = False) -> PeerConfig:
	iface_name = _validate_interface_name(raw.get("interface"))
	if iface_name not in valid_ifaces:
		raise ValueError(f"Peer references unknown interface {iface_name!r}")

	endpoint = raw.get("endpoint")
	return PeerConfig(
		interface=iface_name,
		public_key=_validate_wg_key(raw.get("public_key"), field_name="public_key"),
		preshared_key=_validate_wg_key(raw.get("preshared_key"), field_name="preshared_key") if raw.get("preshared_key") else None,
		peer_address=_validate_peer_allowed_ips(raw.get("peer_address", raw.get("allowed_ips")), field_name="peer_address/allowed_ips"),
		endpoint=_validate_endpoint(endpoint, field_name="endpoint") if endpoint else None,
		persistent_keepalive=25 if is_master else None,
	)


def _get_config_dir() -> Path:
	"""Return the managed WireGuard config directory."""
	WG_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
	return WG_CONFIG_DIR.resolve()


def _get_interface_conf_path(name: str) -> Path:
	"""Return validated config path for an interface."""
	valid_name = _validate_interface_name(name)
	config_dir = _get_config_dir()
	conf_path = (config_dir / f"{valid_name}.conf").resolve()
	if conf_path.parent != config_dir:
		raise ValueError(f"Path traversal detected for interface {valid_name!r}")
	return conf_path


def _read_managed_config(path: Path) -> str | None:
	"""Return file content when it belongs to WireBuddy, else None."""
	try:
		st = path.lstat()
	except FileNotFoundError:
		return None
	if stat.S_ISLNK(st.st_mode):
		raise RuntimeError(f"Refusing to read WireGuard config symlink: {path}")
	if not stat.S_ISREG(st.st_mode):
		return None
	content = path.read_text(encoding="utf-8")
	if content.startswith(_MANAGED_HEADER):
		return content
	return None


def _write_raw_managed_config(conf_path: Path, content: str, *, suffix: str = ".tmp") -> None:
	"""Atomically write managed config content with durability guarantees."""
	fd = -1
	tmp_path: str | None = None
	try:
		fd, tmp_path = tempfile.mkstemp(
			prefix=f".{conf_path.name}.",
			suffix=suffix,
			dir=str(conf_path.parent),
		)
		os.fchmod(fd, 0o600)
		with os.fdopen(fd, "wb") as handle:
			fd = -1
			handle.write(content.encode("utf-8"))
			handle.flush()
			os.fsync(handle.fileno())
		Path(tmp_path).replace(conf_path)
		fsync_dir(conf_path.parent)
	finally:
		if fd != -1:
			os.close(fd)
		if tmp_path is not None:
			Path(tmp_path).unlink(missing_ok=True)


def _get_default_route_iface() -> str | None:
	"""Detect the default-route network interface via `ip route get`."""
	try:
		code, stdout, _ = _run(
			[_IP_BIN, "-4", "route", "get", "1.1.1.1"],
			timeout=_TIMEOUT_WG_SHOW,
		)
		if code == 0 and stdout.strip():
			# "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.2 uid 0"
			parts = stdout.strip().split()
			if "dev" in parts:
				return parts[parts.index("dev") + 1]
	except Exception:
		_log.debug("Failed to detect default route interface", exc_info=True)
	return None


def _fw_rules(family: str, action: str, phy: str) -> list[str]:
	if action == "D":
		forward_rules = [
			f"{family} -D FORWARD -i %i -j ACCEPT",
			f"{family} -D FORWARD -o %i -j ACCEPT",
		]
		nat_action = "D"
	else:
		forward_rules = [
			f"{family} -{action} FORWARD 1 -i %i -j ACCEPT",
			f"{family} -{action} FORWARD 1 -o %i -j ACCEPT",
		]
		# Insert-at-front for the FORWARD chain, append for NAT POSTROUTING.
		nat_action = "A"
	return [
		*forward_rules,
		f"{family} -t nat -{nat_action} POSTROUTING -o {phy} -j MASQUERADE",
	]


def _build_node_post_up(_iface_name: str, cached_phy: str | None = None) -> str:
	phy = cached_phy or _get_default_route_iface() or "eth0"
	if _INTERFACE_RE.fullmatch(phy) is None:
		raise RuntimeError(f"Unsafe default route interface name: {phy!r}")
	rules = [f"{_SYSCTL_BIN} -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 || true"]
	rules.extend(_fw_rules(_IPTABLES_BIN, "I", phy))
	rules.extend(_fw_rules(_IP6TABLES_BIN, "I", phy))
	return "; ".join(rules)


def _build_node_post_down(_iface_name: str, cached_phy: str | None = None) -> str:
	phy = cached_phy or _get_default_route_iface() or "eth0"
	if _INTERFACE_RE.fullmatch(phy) is None:
		raise RuntimeError(f"Unsafe default route interface name: {phy!r}")
	rules = _fw_rules(_IPTABLES_BIN, "D", phy)
	rules.extend(_fw_rules(_IP6TABLES_BIN, "D", phy))
	return "; ".join(rules)


def _render_interface_config(name: str, config: InterfaceConfig, cached_phy: str | None = None) -> str:
	"""Render sanitized WireGuard interface config content."""
	address_parts = [config.address]
	if config.address6:
		address_parts.append(config.address6)

	lines = [
		_MANAGED_HEADER,
		"[Interface]",
		f"PrivateKey = {config.private_key}",
		f"Address = {', '.join(address_parts)}",
		f"ListenPort = {config.listen_port}",
	]

	post_up = _build_node_post_up(name, cached_phy)
	post_down = _build_node_post_down(name, cached_phy)
	lines.append(f"PostUp = {post_up}")
	lines.append(f"PostDown = {post_down}")
	# Same guard as the master writer: an IPv6 zone id may carry separators; one value must stay one line.
	if any(line.splitlines() != [line] for line in lines):
		raise ValueError(f"Refusing to write config with a line break in a value: {name!r}")
	lines.append("")

	return "\n".join(lines) + "\n"


def _write_interface_config(name: str, config: InterfaceConfig, cached_phy: str | None = None) -> bool:
	"""Write a WireGuard interface config file and return True when content changed."""
	conf_path = _get_interface_conf_path(name)
	new_content = _render_interface_config(name, config, cached_phy)
	existing_managed = _read_managed_config(conf_path)
	if conf_path.exists() and existing_managed is None:
		raise ValueError(f"Refusing to overwrite unmanaged WireGuard config: {conf_path}")
	if existing_managed == new_content:
		return False

	_write_raw_managed_config(conf_path, new_content)
	_log.info("Wrote WireGuard config: %s", conf_path)
	return True


def _runtime_tmp_dir() -> Path:
	"""Prefer a root-owned runtime directory for ephemeral key material."""
	for candidate in (Path("/run"), Path("/dev/shm")):  # noqa: S108  (tmpfs candidates chosen so secrets never touch disk, not a temp-file path)
		if candidate.is_dir():
			return candidate
	raise RuntimeError("No ephemeral runtime directory available (/run, /dev/shm). Cannot securely store PSK tempfiles.")


def _write_psk_tempfile(psk: str, iface_name: str) -> Path:
	"""Write PSK to a secure temporary file and return its path."""
	fd = -1
	tmp_path: str | None = None
	try:
		fd, tmp_path = tempfile.mkstemp(
			prefix=f"wg_psk_{iface_name}_",
			dir=str(_runtime_tmp_dir()),
		)
		os.fchmod(fd, 0o600)
		os.write(fd, (psk + "\n").encode("utf-8"))
		os.fsync(fd)
		return Path(tmp_path)
	except BaseException:
		if tmp_path is not None:
			Path(tmp_path).unlink(missing_ok=True)
		raise
	finally:
		if fd != -1:
			os.close(fd)


def _is_managed_interface(name: str) -> bool:
	"""Return True when the interface is backed by a WireBuddy-managed config."""
	try:
		conf_path = _get_interface_conf_path(name)
	except ValueError:
		return False
	return _read_managed_config(conf_path) is not None


def _remove_interface_config(name: str) -> None:
	"""Delete a managed WireGuard config file if present."""
	conf_path = _get_interface_conf_path(name)
	if _read_managed_config(conf_path) is not None:
		conf_path.unlink(missing_ok=True)
		_log.info("Removed WireGuard config: %s", conf_path)


def _applied_snapshot_path(name: str) -> Path:
	"""Return ``<config dir>/.applied/<name>.conf``; wg-quick needs the ``<name>.conf`` basename."""
	return _get_config_dir() / _APPLIED_DIRNAME / f"{_validate_interface_name(name)}.conf"


def _commit_applied_snapshot(name: str, content: str) -> None:
	"""Atomically store the config that ``wg-quick up`` read, so ``down`` runs the hooks that were installed."""
	target = _applied_snapshot_path(name)
	target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
	target.parent.chmod(0o700)
	_write_raw_managed_config(target, content)


def _discard_applied_snapshot(name: str) -> None:
	"""Drop the snapshot of an interface that is no longer up (a missing file is fine)."""
	try:
		_applied_snapshot_path(name).unlink(missing_ok=True)
	except (OSError, ValueError) as exc:
		_log.warning("Failed to remove applied snapshot for %s: %s", name, exc)


def _settle_snapshot_after_failed_up(name: str, content: str | None) -> None:
	"""Align the snapshot with the real state after a failed ``wg-quick up``; never masks the up error."""
	try:
		is_up = name in _get_running_interfaces()
		if is_up and content is not None:
			_commit_applied_snapshot(name, content)
		elif not is_up:
			_discard_applied_snapshot(name)
	except (RuntimeError, OSError, ValueError) as exc:
		_log.error("Failed to settle applied snapshot for %s: %s", name, exc)


def _wg_quick_up(name: str) -> None:
	"""Run ``wg-quick up`` and keep a snapshot of the config it read.

	The file is read first, so a concurrent rewrite cannot leak newer hooks into the
	snapshot. After a failed up (e.g. a timeout) the real interface state decides: an
	interface that is up keeps a snapshot, one that is not up must not leave one.
	"""
	content = _read_managed_config(_get_interface_conf_path(name))
	try:
		was_up = name in _get_running_interfaces()
	except RuntimeError:
		was_up = None
	try:
		_run_checked([_WG_QUICK_BIN, "up", name], timeout=_TIMEOUT_WG_QUICK)
	except RuntimeError:
		# A failed up on a running interface changes nothing; an unknown state keeps the snapshot.
		if was_up is False:
			_settle_snapshot_after_failed_up(name, content)
		raise
	if content is None:
		_discard_applied_snapshot(name)
		return
	try:
		_commit_applied_snapshot(name, content)
	except OSError as exc:
		# A stale snapshot would later tear down with outdated hooks: drop it.
		_log.error("Failed to store applied snapshot for %s: %s", name, exc)
		_discard_applied_snapshot(name)


def _wg_quick_down(name: str) -> tuple[int, str, str]:
	"""Run ``wg-quick down`` against the applied snapshot while one exists, then drop it on success."""
	target = name
	try:
		snapshot = _applied_snapshot_path(name)
		if snapshot.is_file() and not snapshot.is_symlink():
			target = str(snapshot)
	except ValueError:
		pass
	result = _run([_WG_QUICK_BIN, "down", target], timeout=_TIMEOUT_WG_QUICK)
	if result[0] == 0:
		_discard_applied_snapshot(name)
	return result


def _wg_quick_down_checked(name: str) -> None:
	code, stdout, stderr = _wg_quick_down(name)
	if code != 0:
		err = stderr.strip() or stdout.strip() or f"exit code {code}"
		raise RuntimeError(f"Command failed (wg-quick down {name}): {err}")


def _get_running_interfaces() -> set[str]:
	"""Return set of currently running WireGuard interfaces.

	Raises RuntimeError when the query fails: an unknown runtime state must
	not be mistaken for "nothing is running" (that would trigger wg-quick up
	for interfaces that are already active).
	"""
	code, stdout, stderr = _run([_WG_BIN, "show", "interfaces"], timeout=_TIMEOUT_WG_SHOW)
	if code != 0:
		raise RuntimeError(f"Failed to query running WireGuard interfaces: {_redact_keys(stderr.strip() or 'unknown error')}")
	interfaces: set[str] = set()
	for item in stdout.strip().split():
		if _INTERFACE_RE.fullmatch(item):
			interfaces.add(item)
		else:
			_log.warning("Ignoring invalid WireGuard interface name from runtime: %r", item)
	return interfaces


def apply_config(config: dict[str, Any]) -> str:
	"""Apply a full configuration from the master."""
	lock_fd = _open_lock_file()
	try:
		deadline = time.monotonic() + _LOCK_TIMEOUT
		logged_wait = False
		while True:
			try:
				fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
				break
			except BlockingIOError:
				if not logged_wait:
					_log.info("Waiting for WireGuard config lock...")
					logged_wait = True
				remaining = deadline - time.monotonic()
				if remaining <= 0:
					raise RuntimeError(f"Failed to acquire WireGuard config lock after {_LOCK_TIMEOUT}s")
				time.sleep(min(_LOCK_RETRY_INTERVAL, remaining))
		return _apply_config_locked(config)
	finally:
		fcntl.flock(lock_fd, fcntl.LOCK_UN)
		os.close(lock_fd)


def _parse_and_validate(config: dict[str, Any]) -> tuple[str, list[InterfaceConfig], dict[str, list[PeerConfig]]]:
	"""Phase 0: Parse and validate all config objects safely."""
	if not isinstance(config, dict):
		raise ValueError("Config must be a dictionary")

	version = config.get("config_version", "")
	if not isinstance(version, str):
		raise ValueError(f"config_version must be string, got {type(version).__name__}")
	if not 1 <= len(version) <= 128:
		raise ValueError(f"config_version must be between 1 and 128 characters, got {len(version)}")
	if any(ch in version for ch in ("\n", "\r", "\x00")):
		raise ValueError("config_version contains control characters")

	raw_interfaces = config.get("interfaces", [])
	raw_peers = config.get("peers", [])
	raw_master = config.get("master_peer")

	if not isinstance(raw_interfaces, list) or not isinstance(raw_peers, list):
		raise ValueError("Invalid config payload: interfaces/peers must be lists")

	interfaces = [_validate_interface_config(iface) for iface in raw_interfaces]
	if len(interfaces) > _MAX_INTERFACES:
		raise ValueError(f"Config exceeds maximum of {_MAX_INTERFACES} interfaces")

	desired_ifaces = {iface.name for iface in interfaces}
	if len(desired_ifaces) != len(interfaces):
		raise ValueError("Duplicate interface names in config payload")

	peers = [_validate_peer_config(peer, desired_ifaces) for peer in raw_peers]
	if len(peers) > _MAX_INTERFACES * _MAX_PEERS_PER_INTERFACE:
		raise ValueError("Config exceeds maximum total peer count")

	peers_by_interface: dict[str, list[PeerConfig]] = {name: [] for name in desired_ifaces}
	for peer in peers:
		peers_by_interface[peer.interface].append(peer)

	if raw_master is not None:
		if not isinstance(raw_master, dict):
			raise ValueError("master_peer must be a dict or null")
		master_peer = _validate_peer_config(raw_master, desired_ifaces, is_master=True)
		peers_by_interface[master_peer.interface].append(master_peer)

	all_peer_keys: set[str] = set()
	# Host routes are installed with `ip route replace`, so a duplicate would
	# silently move the route to the last peer; reject it before any change.
	host_routes: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
	for iface_peers in peers_by_interface.values():
		if len(iface_peers) > _MAX_PEERS_PER_INTERFACE + 1:  # +1 for master
			raise ValueError("Interface exceeds maximum peer limits")
		for peer in iface_peers:
			if peer.public_key in all_peer_keys:
				raise ValueError(f"Duplicate peer public key across interfaces: {peer.public_key[:8]}...")
			all_peer_keys.add(peer.public_key)
			for item in peer.peer_address.split(","):
				route = ipaddress.ip_interface(item.strip()).network
				if route in host_routes:
					raise ValueError(f"Duplicate peer host route {route} in config payload")
				host_routes.add(route)

	return version, interfaces, peers_by_interface


def _write_interface_configs(interfaces: list[InterfaceConfig]) -> dict[str, bool]:
	"""Phase 1: Write all configurations."""
	default_route_iface = _get_default_route_iface()
	changed_map: dict[str, bool] = {}
	for iface in interfaces:
		changed_map[iface.name] = _write_interface_config(iface.name, iface, default_route_iface)
	return changed_map


def _restore_interface_runtime(name: str, backup_content: str | None, peers: dict[str, PeerState] | None = None) -> None:
	"""Best-effort restore of an interface's previous config and runtime state.

	Used both for a single interface's own reload failure and for rolling
	back interfaces that already succeeded when a later interface in the
	same apply_config() call fails. wg-quick down/up drops the runtime peers
	and their routes, so the pre-change peer snapshot is re-applied.
	"""
	conf_path = _get_interface_conf_path(name)
	_wg_quick_down(name)
	if backup_content is None:
		_log.critical("No previous managed config available to restore for %s; interface left down", name)
		return
	try:
		_write_raw_managed_config(conf_path, backup_content, suffix=".restore.tmp")
		_wg_quick_up(name)
		if peers:
			_restore_peer_state(name, peers)
		_log.warning("Successfully restored previous config for %s", name)
	except Exception as restore_exc:
		_log.critical("Failed to restore %s (interface offline or peers incomplete): %s", name, restore_exc)


def _sync_one_interface_state(
	name: str,
	changed: bool,
	running: set[str],
	backup_content: str | None,
	peers: dict[str, PeerState] | None = None,
) -> str | None:
	"""Start or reload a single interface. Restores itself on reload failure.

	Returns "started" or "reloaded" when the runtime state was modified and
	None when nothing was touched (running and unchanged). Bringing up a
	not-yet-running interface for the first time has nothing to restore to,
	so only the reload path (an already-running interface with a changed
	config) rolls itself back on failure.
	"""
	if name not in running:
		_log.info("Bringing up interface %s...", name)
		_wg_quick_up(name)
		_log.info("Interface %s is up", name)
		return "started"
	if not changed:
		return None
	_log.info("Reloading interface %s (config changed)...", name)
	try:
		_wg_quick_down_checked(name)
		_wg_quick_up(name)
		_log.info("Interface %s reloaded", name)
	except RuntimeError as exc:
		_log.critical("Interface reload failed for %s: %s", name, exc)
		_log.warning("Attempting to restore previous config for %s...", name)
		_restore_interface_runtime(name, backup_content, peers)
		raise
	return "reloaded"


def _sync_interface_states(
	interfaces: list[InterfaceConfig],
	changed_map: dict[str, bool],
	backups: dict[str, str],
	running: set[str],
	peer_snapshots: dict[str, dict[str, PeerState]],
) -> list[tuple[str, str]]:
	"""Phase 2: Start or reload interfaces, rolling back modified ones on failure.

	_sync_one_interface_state() restores itself when its own reload fails.
	Interfaces that were started or reloaded earlier in this loop are rolled
	back as well: reloaded ones go back to their old config and peers, newly
	started ones are brought down again. Interfaces that were running and
	unchanged were never touched and are never bounced.

	Returns the (name, action) pairs of the modified interfaces, so a later
	failing phase can roll them back with _rollback_interface_runtime().
	"""
	modified: list[tuple[str, str]] = []
	try:
		for iface in interfaces:
			name = iface.name
			action = _sync_one_interface_state(name, changed_map.get(name, False), running, backups.get(name), peer_snapshots.get(name))
			if action is not None:
				modified.append((name, action))
	except Exception:
		_rollback_interface_runtime(modified, backups, peer_snapshots)
		raise
	return modified


def _rollback_interface_runtime(
	modified: list[tuple[str, str]],
	backups: dict[str, str],
	peer_snapshots: dict[str, dict[str, PeerState]],
) -> None:
	"""Best-effort: reloaded interfaces get their old config and peers back, started ones go down."""
	for name, action in reversed(modified):
		try:
			if action == "reloaded":
				_restore_interface_runtime(name, backups.get(name), peer_snapshots.get(name))
			else:
				_wg_quick_down(name)
		except Exception:
			_log.exception("Failed to restore interface %s during cross-interface rollback", name)


def _restore_interface_files(interfaces: list[InterfaceConfig], backups: dict[str, str]) -> None:
	"""Best-effort restore of every interface config file to its pre-apply state.

	Covers interfaces whose runtime was never touched (a later interface
	failed first): files that did not exist before are removed, others get
	their previous content back.
	"""
	for iface in interfaces:
		name = iface.name
		try:
			backup = backups.get(name)
			if backup is None:
				_remove_interface_config(name)
			else:
				conf_path = _get_interface_conf_path(name)
				if _read_managed_config(conf_path) != backup:
					_write_raw_managed_config(conf_path, backup, suffix=".restore.tmp")
					_log.warning("Restored previous config file for %s", name)
		except Exception:
			_log.exception("Failed to restore config file for %s", name)


def _remove_orphaned_interfaces(desired_ifaces: set[str]) -> None:
	"""Phase 4: Turn off interfaces no longer in config."""
	running = _get_running_interfaces()
	for name in running - desired_ifaces:
		if _is_managed_interface(name):
			_log.info("Bringing down removed interface %s...", name)
			_wg_quick_down_checked(name)
			_remove_interface_config(name)


def _apply_config_locked(config: dict[str, Any]) -> str:
	"""Inner apply_config orchestration."""
	version, interfaces, peers_by_interface = _parse_and_validate(config)

	# Runtime state and snapshots are read before the first change, so a failing
	# query aborts the apply with nothing modified.
	running = _get_running_interfaces()
	desired_names = [iface.name for iface in interfaces]
	peer_snapshots = {name: _get_current_peer_state(name) for name in desired_names if name in running}
	backups = {name: managed_config for name in desired_names if (managed_config := _read_managed_config(_get_interface_conf_path(name))) is not None}

	# Phases 1-3 are one transaction: a failure restores the runtime and the files of
	# all interfaces (also the not yet processed ones). Phase 2 rolls back its own failure.
	modified: list[tuple[str, str]] = []
	try:
		changed_map = _write_interface_configs(interfaces)
		modified = _sync_interface_states(interfaces, changed_map, backups, running, peer_snapshots)
		# Phase 3: Peers (handles normal node peers + master peer)
		_sync_peers_for_interfaces(interfaces, peers_by_interface)
	except Exception:
		_rollback_interface_runtime(modified, backups, peer_snapshots)
		_restore_interface_files(interfaces, backups)
		raise

	# Phase 4: Teardown old. Removed interfaces keep no backup, so this stays outside the rollback.
	desired_ifaces = {i.name for i in interfaces}
	_remove_orphaned_interfaces(desired_ifaces)

	return version


def _ensure_routes_for_allowed_ips(iface_name: str, allowed_ips: str) -> None:
	"""Add routes for allowed-ips to the WireGuard interface.

	Rolls back any routes already added in this call if a later one fails,
	so a partial failure doesn't leave orphaned routes behind.
	"""
	added: list[tuple[str, str]] = []
	try:
		for raw_ip_str in allowed_ips.split(","):
			ip_str = raw_ip_str.strip()
			if not ip_str:
				continue
			ip_family_flag = "-6" if ":" in ip_str.split("/")[0] else "-4"
			code, _, stderr = _run([_IP_BIN, ip_family_flag, "route", "replace", ip_str, "dev", iface_name], timeout=_TIMEOUT_WG_SET)
			if code != 0:
				raise RuntimeError(f"Failed to add route {ip_str} dev {iface_name}: {stderr.strip() or 'unknown error'}")
			_log.debug("Added route %s dev %s", ip_str, iface_name)
			added.append((ip_family_flag, ip_str))
	except Exception:
		for ip_family_flag, ip_str in reversed(added):
			_run([_IP_BIN, ip_family_flag, "route", "delete", ip_str, "dev", iface_name], timeout=_TIMEOUT_WG_SET)
		raise


def _wipe_and_unlink(path: Path) -> None:
	"""Best-effort wipe before unlinking short-lived secret material."""
	try:
		size = path.stat().st_size
	except FileNotFoundError:
		return
	except OSError as exc:
		_log.debug("Failed to stat tempfile %s for wipe: %s", path, exc)
		size = 0

	if size > 0:
		try:
			with path.open("wb", buffering=0) as handle:
				handle.write(b"\x00" * size)
				handle.flush()
				os.fsync(handle.fileno())
		except OSError as exc:
			_log.debug("Failed to wipe tempfile %s before unlink: %s", path, exc)

	try:
		path.unlink(missing_ok=True)
	except OSError as exc:
		_log.debug("Failed to unlink tempfile %s: %s", path, exc)


def _get_current_peer_state(iface_name: str) -> dict[str, PeerState]:
	"""Return dict mapping public_key -> PeerState for current peers."""
	code, stdout, stderr = _run(
		[_WG_BIN, "show", iface_name, "dump"],
		timeout=_TIMEOUT_WG_SHOW,
	)
	if code != 0:
		raise RuntimeError(f"Failed to query peers for {iface_name}: {_redact_keys(stderr.strip() or 'unknown error')}")
	state: dict[str, PeerState] = {}
	for line in stdout.strip().split("\n"):
		parts = line.split("\t")
		if len(parts) == 4:
			continue
		if len(parts) == 8 and _WG_KEY_RE.fullmatch(parts[0]):
			keepalive = int(parts[7]) if parts[7].isdigit() and int(parts[7]) > 0 else None
			state[parts[0]] = PeerState(
				allowed_ips=parts[3],
				endpoint=parts[2] if parts[2] != "(none)" else None,
				preshared_key=parts[1] if _WG_KEY_RE.fullmatch(parts[1]) else None,
				persistent_keepalive=keepalive,
			)
	return state


def _delete_routes_for_allowed_ips(iface_name: str, allowed_ips: str) -> None:
	"""Best-effort removal of routes for a peer's allowed IPs."""
	for raw_ip in allowed_ips.split(","):
		ip = raw_ip.strip()
		if ip:
			ip_family_flag = "-6" if ":" in ip else "-4"
			_run([_IP_BIN, ip_family_flag, "route", "delete", ip, "dev", iface_name])


def _restore_peer_state(iface_name: str, previous: dict[str, PeerState]) -> None:
	"""Best-effort restoration of peer runtime state after sync failure."""
	current = _get_current_peer_state(iface_name)
	for key, peer in current.items():
		if key in previous:
			continue
		_delete_routes_for_allowed_ips(iface_name, peer.allowed_ips)
		_run([_WG_BIN, "set", iface_name, "peer", key, "remove"], timeout=_TIMEOUT_WG_SET)

	for key, peer in previous.items():
		current_peer = current.get(key)
		if current_peer is not None and current_peer.allowed_ips != peer.allowed_ips:
			_delete_routes_for_allowed_ips(iface_name, current_peer.allowed_ips)

		if current_peer is not None and current_peer.endpoint is not None and peer.endpoint is None:
			_run_checked([_WG_BIN, "set", iface_name, "peer", key, "remove"], timeout=_TIMEOUT_WG_SET)

		cmd = [_WG_BIN, "set", iface_name, "peer", key, "allowed-ips", peer.allowed_ips]
		if peer.endpoint:
			cmd.extend(["endpoint", peer.endpoint])
		cmd.extend(["persistent-keepalive", str(peer.persistent_keepalive or 0)])
		if peer.preshared_key:
			psk_path = _write_psk_tempfile(peer.preshared_key, iface_name)
			try:
				cmd.extend(["preshared-key", str(psk_path)])
				_run_checked(cmd, timeout=_TIMEOUT_WG_SET)
			finally:
				_wipe_and_unlink(psk_path)
		else:
			cmd.extend(["preshared-key", "/dev/null"])
			_run_checked(cmd, timeout=_TIMEOUT_WG_SET)
		_ensure_routes_for_allowed_ips(iface_name, peer.allowed_ips)


def _sync_peers_for_interfaces(
	interfaces: list[InterfaceConfig],
	peers_by_interface: dict[str, list[PeerConfig]],
) -> None:
	"""Synchronise peers across all interfaces, rolling back completed ones on failure.

	_sync_peers_for_interface() already restores its own interface if it fails,
	but earlier interfaces in this loop that already succeeded were previously
	left on the new config, mixing old and new state when a later interface
	fails. Snapshot every interface first so any of them can be restored.
	"""
	peer_backups = {iface.name: _get_current_peer_state(iface.name) for iface in interfaces}
	completed: list[str] = []
	try:
		for iface in interfaces:
			_sync_peers_for_interface(iface.name, peers_by_interface.get(iface.name, []))
			completed.append(iface.name)
	except Exception:
		for name in reversed(completed):
			try:
				_restore_peer_state(name, peer_backups[name])
			except Exception:
				_log.exception("Failed to restore peer state for %s during cross-interface rollback", name)
		raise


def _sync_peers_for_interface(iface_name: str, desired_peers: list[PeerConfig]) -> None:
	"""Synchronise peers for an interface (diff-based). Handles additions and removals."""
	current_state = _get_current_peer_state(iface_name)
	try:
		_sync_peers_for_interface_unchecked(iface_name, desired_peers, current_state)
	except Exception:
		_log.exception("Peer sync failed for %s; attempting best-effort peer rollback", iface_name)
		try:
			_restore_peer_state(iface_name, current_state)
		except Exception:
			_log.exception("Peer rollback failed for %s", iface_name)
		raise


def _sync_peers_for_interface_unchecked(
	iface_name: str,
	desired_peers: list[PeerConfig],
	current_state: dict[str, PeerState],
) -> None:
	"""Synchronise peers without outer rollback handling."""
	current_keys = set(current_state)

	desired_keys: set[str] = set()
	desired_map: dict[str, PeerConfig] = {}
	for p in desired_peers:
		desired_keys.add(p.public_key)
		desired_map[p.public_key] = p

	for key in current_keys - desired_keys:
		_log.info("Removing peer %s... from %s", key[:8], iface_name)
		ip_str = current_state[key].allowed_ips
		_run_checked([_WG_BIN, "set", iface_name, "peer", key, "remove"], timeout=_TIMEOUT_WG_SET)
		_delete_routes_for_allowed_ips(iface_name, ip_str)

	changed = 0
	for key in desired_keys:
		p = desired_map[key]
		desired_ips = p.peer_address.replace(" ", "")
		current_peer = current_state.get(key, PeerState("", None, None, None))
		current_ips = current_peer.allowed_ips.replace(" ", "")
		current_endpoint = current_peer.endpoint
		endpoint_removed = key in current_keys and current_endpoint is not None and p.endpoint is None

		needs_update = (
			key not in current_keys
			or desired_ips != current_ips
			or p.endpoint != current_endpoint
			or p.persistent_keepalive != current_peer.persistent_keepalive
			or p.preshared_key is not None
		)

		if not needs_update:
			continue

		if key in current_keys and desired_ips != current_ips:
			_delete_routes_for_allowed_ips(iface_name, current_peer.allowed_ips)

		if endpoint_removed:
			_run_checked([_WG_BIN, "set", iface_name, "peer", key, "remove"], timeout=_TIMEOUT_WG_SET)

		cmd = [_WG_BIN, "set", iface_name, "peer", key, "allowed-ips", p.peer_address]
		if p.endpoint:
			cmd.extend(["endpoint", p.endpoint])
		cmd.extend(["persistent-keepalive", str(p.persistent_keepalive or 0)])

		if p.preshared_key:
			psk_path = _write_psk_tempfile(p.preshared_key, iface_name)
			try:
				cmd.extend(["preshared-key", str(psk_path)])
				_run_checked(cmd, timeout=_TIMEOUT_WG_SET)
			finally:
				_wipe_and_unlink(psk_path)
		else:
			cmd.extend(["preshared-key", "/dev/null"])
			_run_checked(cmd, timeout=_TIMEOUT_WG_SET)

		try:
			_ensure_routes_for_allowed_ips(iface_name, p.peer_address)
		except Exception:
			_log.warning("Rolling back peer %s on %s after failed route/runtime update", key[:8], iface_name)
			_run([_WG_BIN, "set", iface_name, "peer", key, "remove"], timeout=_TIMEOUT_WG_SET)
			raise
		changed += 1
		_log.debug("Synced peer on %s: %s...", iface_name, key[:8])

	_log.info(
		"Peer sync for %s: %d desired, %d changed, %d removed",
		iface_name,
		len(desired_keys),
		changed,
		len(current_keys - desired_keys),
	)


def shutdown_all_interfaces() -> None:
	"""Bring down all managed WireGuard interfaces.

	Raises RuntimeError aggregating every interface that failed to go down,
	so callers can tell a clean shutdown from one that left an interface
	active in the host network namespace.
	"""
	running = _get_running_interfaces()
	failures: list[str] = []
	for name in running:
		if _is_managed_interface(name):
			_log.info("Shutting down interface %s...", name)
			code, _, stderr = _wg_quick_down(name)
			if code != 0:
				_log.error("Failed to bring down interface %s: %s", name, stderr.strip() or "unknown error")
				failures.append(name)
	if failures:
		raise RuntimeError(f"Failed to shut down interface(s): {', '.join(failures)}")


def get_wg_dump() -> dict[str, dict[str, Any]]:
	"""Collect `wg show all dump` and return structured data."""
	code, stdout, _ = _run([_WG_BIN, "show", "all", "dump"], timeout=_TIMEOUT_WG_SHOW)
	if code != 0 or not stdout.strip():
		return {}

	result: dict[str, dict[str, Any]] = {}
	peer_interfaces: dict[str, str] = {}
	current_iface = ""
	for line in stdout.strip().split("\n"):
		parts = line.split("\t")
		if len(parts) == 5:
			current_iface = parts[0]
			continue
		if len(parts) != 9:
			_log.debug("Malformed wg dump line ignored: %r", line)
			continue
		pubkey = parts[1]
		if _WG_KEY_RE.fullmatch(pubkey) is None:
			_log.debug("Skipping wg dump line with invalid public key: %r", pubkey[:16])
			continue
		try:
			if pubkey in result:
				_log.warning(
					"Duplicate peer pubkey %s in wg dump on %s (previous: %s)",
					pubkey[:8] if pubkey else "unknown",
					current_iface or "unknown",
					peer_interfaces.get(pubkey, "unknown"),
				)
			result[pubkey] = {
				"endpoint": parts[3] if parts[3] != "(none)" else None,
				"latest_handshake": int(parts[5]) if parts[5] != "0" else None,
				"transfer_rx": int(parts[6]),
				"transfer_tx": int(parts[7]),
			}
			peer_interfaces[pubkey] = current_iface or "unknown"
		except ValueError:
			_log.debug("Skipping malformed wg dump line for peer %s", pubkey[:8] if pubkey else "unknown")
	return result
