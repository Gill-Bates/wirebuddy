#!/usr/bin/env python3
#
# tests/test_wireguard_hook_validation.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""PostUp/PostDown hook validation (size, charset) and the applied-config snapshot wg-quick tears down against."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from app.api.wireguard_config import _validate_hook


def test_valid_hook_passes():
	hook = "iptables -A FORWARD -i wg0 -j ACCEPT; ip link show wg0"
	assert _validate_hook(hook, "PostUp") == hook


def test_oversized_hook_is_rejected():
	hook = "; ".join(["ip link show wg0"] * 200)
	assert len(hook) > 2048
	with pytest.raises(ValueError, match="too long"):
		_validate_hook(hook, "PostUp")


def test_non_ascii_hook_is_rejected():
	with pytest.raises(ValueError, match="printable ASCII"):
		_validate_hook("ip link show wgä0", "PostDown")


@pytest.mark.parametrize(
	"hook",
	[
		"ip -batch /tmp/rules",
		"ip -b /tmp/rules",
		"ip --batch /tmp/rules",
		"ip -force -batch /tmp/rules",
		"nft -f /tmp/rules",
		"nft --file /tmp/rules",
		"nft --file=/tmp/rules",
		"nft -nf /tmp/rules",
	],
)
def test_file_and_batch_modes_are_rejected(hook):
	with pytest.raises(ValueError, match="arbitrary programs"):
		_validate_hook(hook, "PostUp")


@pytest.mark.parametrize(
	"hook",
	[
		"ip -4 route add 10.0.0.0/24 dev wg0",
		"ip -6 addr show dev wg0",
		"ip -br link show wg0",
		"nft add rule inet filter forward iifname wg0 accept",
		"nft list ruleset",
		"iptables -A FORWARD -i wg0 -j ACCEPT",
	],
)
def test_normal_ip_nft_commands_still_pass(hook):
	assert _validate_hook(hook, "PostUp") == hook


@pytest.mark.parametrize(
	"hook",
	[
		"ip net ex ns /bin/sh",
		"ip n e ns /bin/sh",
		"ip -n ns link show",
		"ip netns exec ns /bin/sh",
		"sysctl -p /etc/sysctl.conf",
		"sysctl --load /etc/sysctl.conf",
		"sysctl -w kernel.core_pattern=/tmp/x",
		"sysctl -w kernel.modprobe=/tmp/x",
		"sysctl -w net.ipv4.ip_forward=2",
		"sysctl -w net.ipv4.ip_forward=1 kernel.modprobe=/tmp/x",
	],
)
def test_abbreviated_ip_subcommands_and_unsafe_sysctl_are_rejected(hook):
	with pytest.raises(ValueError):
		_validate_hook(hook, "PostUp")


@pytest.mark.parametrize(
	"hook",
	[
		"ip route add 10.0.0.0/24 dev wg0",
		"ip -6 rule add fwmark 1 table 100",
		"ip address add 10.0.0.1/24 dev wg0",
		"sysctl -w net.ipv4.ip_forward=1",
		"sysctl -q -w net.ipv6.conf.all.forwarding=1",
		"sysctl -w net.ipv4.conf.%i.rp_filter=0",
	],
)
def test_allowed_ip_and_sysctl_forms_pass(hook):
	assert _validate_hook(hook, "PostUp") == hook


@pytest.mark.parametrize("name", ["wg0", "a", "wg-0_x", "a" * 15])
def test_interface_name_accepted_at_both_boundaries(name):
	from app.api.wireguard_config import _validate_interface_name_for_fs
	from app.api.wireguard_utils import validate_interface_name

	assert validate_interface_name(name) == name
	assert _validate_interface_name_for_fs(name) == name


@pytest.mark.parametrize("name", ["", "0wg", "-wg", "a" * 16, "../wg0", "wg/0", "wg 0", "wg.0"])
def test_interface_name_rejected_with_boundary_specific_errors(name):
	from fastapi import HTTPException

	from app.api.wireguard_config import (
		ConfigWriteError,
		_validate_interface_name_for_fs,
	)
	from app.api.wireguard_utils import validate_interface_name

	with pytest.raises(HTTPException) as exc:
		validate_interface_name(name)
	assert exc.value.status_code == 400
	with pytest.raises(ConfigWriteError):
		_validate_interface_name_for_fs(name)


def _suggest(monkeypatch, rows):
	import asyncio

	from app.api import wireguard_interfaces_crud as crud

	monkeypatch.setattr(crud, "list_interfaces", lambda _conn: rows)
	return asyncio.run(crud.get_next_subnet(conn=None, _=None))["data"]


def _iface(address=None, address6=None, port=None):
	return {"address": address, "address6": address6, "listen_port": port}


def test_next_subnet_default_without_interfaces(monkeypatch):
	data = _suggest(monkeypatch, [])
	assert data["address"] == "10.13.13.1/24"
	assert data["address6"] == "fd13:13:d::1/64"
	assert data["listen_port"] == 51820


def test_next_subnet_skips_range_covered_by_slash16(monkeypatch):
	from fastapi import HTTPException

	# 10.13.0.0/16 holds every candidate in the suggestion range
	with pytest.raises(HTTPException) as exc:
		_suggest(monkeypatch, [_iface("10.13.13.1/16")])
	assert exc.value.status_code == 409


def test_next_subnet_skips_range_covered_by_slash22(monkeypatch):
	# 10.13.12.0/22 covers 10.13.12.0 - 10.13.15.255
	data = _suggest(monkeypatch, [_iface("10.13.13.1/22")])
	assert data["address"] == "10.13.16.1/24"


def test_next_subnet_skips_ipv6_overlap(monkeypatch):
	from fastapi import HTTPException

	# fd13:13::/32 covers every fd13:13:X::/64 candidate
	with pytest.raises(HTTPException) as exc:
		_suggest(monkeypatch, [_iface(address6="fd13:13:d::1/32")])
	assert exc.value.status_code == 409
	# a /48 only blocks its own /64 range
	data = _suggest(monkeypatch, [_iface(address6="fd13:13:d::1/48")])
	assert data["address6"] == "fd13:13:e::1/64"
	data = _suggest(monkeypatch, [_iface(address6="fd13:13:d::1/64")])
	assert data["address6"] == "fd13:13:e::1/64"


# --- applied-config snapshot: wg-quick down runs the hooks that were really installed ---

_WG_QUICK_CONF = re.compile(r"(^|/)([a-zA-Z0-9_=+.-]{1,15})\.conf$")


class _FakeWgQuick:
	"""Stand-in for wg/wg-quick: reads the config file it is handed and records the PostDown it would run."""

	def __init__(self, conf_dir):
		self.conf_dir = conf_dir
		self.active: set[str] = set()
		self.fail_down = False
		self.fail_up = False
		self.up_timeout_applies: bool | None = None  # None: normal; else up raises a timeout, interface up if True
		self.executed: list[tuple[str, str, str]] = []  # (action, interface, PostDown text)

	@staticmethod
	def _post_down(path) -> str:
		return next(
			(line.split("=", 1)[1].strip() for line in path.read_text().splitlines() if line.startswith("PostDown")),
			"",
		)

	async def __call__(self, *args: str) -> tuple[int, str, str]:
		if args[:3] == ("wg", "show", "interfaces"):
			return 0, " ".join(sorted(self.active)), ""
		if args[:2] == ("wg", "show"):
			return (0, "", "") if args[2] in self.active else (1, "", "not a WireGuard interface")
		assert args[0] == "wg-quick"
		action, target = args[1], args[2]
		bare_name = re.fullmatch(r"[a-zA-Z0-9_=+.-]{1,15}", target) is not None
		path = self.conf_dir / f"{target}.conf" if bare_name else Path(target)
		match = _WG_QUICK_CONF.search(str(path))
		if match is None:
			return (
				1,
				"",
				"The config file must be a valid interface name, followed by .conf",
			)
		if not path.exists():
			return 1, "", f"`{path}' does not exist"
		name = match.group(2)
		if action == "up":
			if self.up_timeout_applies is not None:
				if self.up_timeout_applies:
					self.active.add(name)
				raise TimeoutError("wg-quick up timed out")
			if self.fail_up or name in self.active:
				return 1, "", "up failed"
			self.active.add(name)
			self.executed.append(("up", name, self._post_down(path)))
			return 0, "", ""
		if self.fail_down:
			return 1, "", "down failed"
		self.active.discard(name)
		self.executed.append(("down", name, self._post_down(path)))
		return 0, "", ""


def _conf(post_down: str) -> str:
	return f"[Interface]\nAddress = 10.13.13.1/24\nPostDown = {post_down}\n"


@pytest.fixture
def wg_env(tmp_path, monkeypatch):
	from app.api import wireguard_interfaces as wi
	from app.api import wireguard_utils as wu

	fake = _FakeWgQuick(tmp_path)
	monkeypatch.setattr(wu, "WG_CONFIG_PATH", tmp_path)
	monkeypatch.setattr(wi, "WG_CONFIG_PATH", tmp_path)
	monkeypatch.setattr(wi, "_run_wg_command_with_timeout", fake)

	async def _apply(name, conn):
		from app.api.wireguard_isolation import IsolationResult

		return IsolationResult(applied=True)

	async def _cleanup(name):
		return None

	monkeypatch.setattr(wi, "apply_client_isolation_runtime", _apply)
	monkeypatch.setattr(wi, "cleanup_client_isolation", _cleanup)
	return wi, wu, fake, tmp_path


def test_snapshot_path_is_accepted_by_wg_quick_naming_rule(tmp_path):
	from app.api.wireguard_utils import applied_snapshot_path

	path = applied_snapshot_path("wg0", tmp_path)
	match = _WG_QUICK_CONF.search(str(path))
	assert match is not None
	assert match.group(2) == "wg0"
	assert path.name == "wg0.conf"
	# The naive "<name>.conf.applied" would make wg-quick refuse the file.
	assert _WG_QUICK_CONF.search(str(tmp_path / "wg0.conf.applied")) is None
	with pytest.raises(ValueError):
		applied_snapshot_path("../wg0", tmp_path)


def test_restart_removes_old_rules_via_snapshot_after_config_rewrite(wg_env):
	wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("iptables -D OLD-10.13.13.0/24"))
	assert asyncio.run(wi.interface_up("wg0", None, None)).status
	snapshot = wu.applied_snapshot_path("wg0", conf_dir)
	assert snapshot.read_text() == _conf("iptables -D OLD-10.13.13.0/24")
	assert snapshot.stat().st_mode & 0o777 == 0o600
	assert snapshot.parent.stat().st_mode & 0o777 == 0o700

	# A PATCH rewrites the live config while the interface keeps running.
	(conf_dir / "wg0.conf").write_text(_conf("iptables -D NEW-10.13.14.0/24"))
	asyncio.run(wi.interface_restart("wg0", None, None))

	assert fake.executed == [
		("up", "wg0", "iptables -D OLD-10.13.13.0/24"),
		("down", "wg0", "iptables -D OLD-10.13.13.0/24"),
		("up", "wg0", "iptables -D NEW-10.13.14.0/24"),
	]
	assert snapshot.read_text() == _conf("iptables -D NEW-10.13.14.0/24")


def test_down_uses_snapshot_and_removes_it_on_success_only(wg_env):
	wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("OLD"))
	asyncio.run(wi.interface_up("wg0", None, None))
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))

	fake.fail_down = True
	with pytest.raises(wi.HTTPException):
		asyncio.run(wi.interface_down("wg0", None, None))
	assert wu.has_applied_snapshot("wg0", conf_dir)

	fake.fail_down = False
	asyncio.run(wi.interface_down("wg0", None, None))
	assert fake.executed[-1] == ("down", "wg0", "OLD")
	assert not wu.has_applied_snapshot("wg0", conf_dir)


def test_failed_up_keeps_snapshot_of_the_running_interface(wg_env):
	wi, wu, _fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("OLD"))
	asyncio.run(wi.interface_up("wg0", None, None))
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	with pytest.raises(wi.HTTPException):
		asyncio.run(wi.interface_up("wg0", None, None))  # already running: wg-quick up fails
	assert wu.applied_snapshot_path("wg0", conf_dir).read_text() == _conf("OLD")


def test_down_without_snapshot_keeps_plain_name(wg_env):
	wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("LEGACY"))
	fake.active.add("wg0")  # started before snapshots existed
	asyncio.run(wi.interface_down("wg0", None, None))
	assert fake.executed == [("down", "wg0", "LEGACY")]
	assert wu.wg_quick_down_target("wg0", conf_dir) == "wg0"


def test_symlinked_snapshot_is_ignored(wg_env):
	_wi, wu, _fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("LIVE"))
	target = conf_dir / "elsewhere.conf"
	target.write_text(_conf("EVIL"))
	snapshot = wu.applied_snapshot_path("wg0", conf_dir)
	snapshot.parent.mkdir(mode=0o700)
	snapshot.symlink_to(target)
	assert wu.wg_quick_down_target("wg0", conf_dir) == "wg0"


def test_restart_when_config_vanished_still_tears_down_with_snapshot(wg_env):
	wi, _wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("OLD"))
	asyncio.run(wi.interface_up("wg0", None, None))
	(conf_dir / "wg0.conf").unlink()
	asyncio.run(wi.interface_down("wg0", None, None))
	assert fake.executed[-1] == ("down", "wg0", "OLD")


def _auto_iface(address="10.13.13.1/24", address6=None, outbound="ens3", auto=True):
	import ipaddress

	from app.utils.wireguard_hooks import build_default_firewall_rules

	v6 = str(ipaddress.ip_interface(address6).network) if address6 else None
	up, down = build_default_firewall_rules(str(ipaddress.ip_interface(address).network), v6, outbound)
	return {
		"address": address,
		"address6": address6,
		"post_up": up,
		"post_down": down,
		"hooks_auto": int(auto),
	}


def _resolve(iface, new_address=None, new_address6=None, **fields):
	from app.api import wireguard_interfaces_crud as crud

	return crud._resolve_update_hooks(
		iface,
		crud.InterfaceUpdate(**fields),
		new_address or iface["address"],
		new_address6 if new_address6 is not None else iface["address6"],
	)


def test_auto_hooks_follow_address_change_and_keep_the_outbound_interface():
	from app.utils.wireguard_hooks import build_default_firewall_rules

	iface = _auto_iface()
	up, down, auto = _resolve(iface, new_address="10.20.0.1/24", address="10.20.0.1/24")
	assert auto is True
	assert (up, down) == build_default_firewall_rules("10.20.0.0/24", None, "ens3")
	assert "10.13.13.0/24" not in up and "10.13.13.0/24" not in down


def test_auto_hooks_follow_address6_change():
	iface = _auto_iface(address6="fd13::1/64")
	up, _down, auto = _resolve(iface, new_address6="fd20::1/64", address6="fd20::1/64")
	assert auto is True
	assert "fd20::/64" in up and "fd13::/64" not in up


def test_auto_hooks_unchanged_without_address_change_or_with_identical_resend():
	iface = _auto_iface()
	assert _resolve(iface, dns="1.1.1.1") == (
		iface["post_up"],
		iface["post_down"],
		True,
	)
	# A client sending the stored hook back is not a user edit.
	assert _resolve(iface, post_up=iface["post_up"], address=iface["address"]) == (
		iface["post_up"],
		iface["post_down"],
		True,
	)


@pytest.mark.parametrize("field", ["post_up", "post_down"])
def test_user_supplied_hook_clears_the_flag_and_is_never_overwritten(field):
	iface = _auto_iface()
	up, down, auto = _resolve(
		iface,
		new_address="10.20.0.1/24",
		address="10.20.0.1/24",
		**{field: "iptables -A FORWARD -i %i -j ACCEPT"},
	)
	assert auto is False
	assert (up if field == "post_up" else down) == "iptables -A FORWARD -i %i -j ACCEPT"
	# The counterpart keeps its stored value; nothing is regenerated for the new subnet.
	other = iface["post_down"] if field == "post_up" else iface["post_up"]
	assert (down if field == "post_up" else up) == other


def test_hooks_without_flag_are_never_regenerated():
	iface = _auto_iface(auto=False)
	assert _resolve(iface, new_address="10.20.0.1/24", address="10.20.0.1/24") == (
		iface["post_up"],
		iface["post_down"],
		False,
	)


def _create_hooks(monkeypatch, post_up=None, post_down=None, v6=None, fields_set=frozenset()):
	from app.api import wireguard_interfaces_crud as crud

	monkeypatch.setattr(crud, "_get_default_route_iface", lambda: "ens3")
	return crud._resolve_create_hooks(post_up, post_down, "10.13.13.0/24", v6, fields_set)


def test_create_without_hooks_generates_defaults_and_sets_the_flag(monkeypatch):
	from app.utils.wireguard_hooks import build_default_firewall_rules

	up, down, auto = _create_hooks(monkeypatch, v6="fd13::1/64")
	assert (up, down) == build_default_firewall_rules("10.13.13.0/24", "fd13::/64", "ens3")
	assert auto is True


@pytest.mark.parametrize("field", ["post_up", "post_down"])
def test_create_with_a_single_hook_leaves_the_counterpart_empty(monkeypatch, field):
	hook = "iptables -A FORWARD -i %i -j ACCEPT"
	up, down, auto = _create_hooks(monkeypatch, **{field: hook})
	assert auto is False
	assert (up, down) == ((hook, None) if field == "post_up" else (None, hook))


@pytest.mark.parametrize("value", ["", None])
def test_create_with_both_hooks_explicitly_empty_generates_no_defaults(monkeypatch, value):
	assert _create_hooks(monkeypatch, value, value, fields_set={"post_up", "post_down"}) == (None, None, False)


def test_create_with_missing_hooks_still_differs_from_explicitly_empty(monkeypatch):
	_up, _down, auto = _create_hooks(monkeypatch, fields_set={"name"})
	assert auto is True


@pytest.mark.parametrize("field", ["post_up", "post_down"])
@pytest.mark.parametrize("value", ["", None])
def test_create_with_one_hook_explicitly_empty_and_the_other_omitted_generates_no_defaults(monkeypatch, field, value):
	hooks = {field: value}
	assert _create_hooks(monkeypatch, **hooks, fields_set={field}) == (None, None, False)


def test_create_with_both_hooks_keeps_them_and_clears_the_flag(monkeypatch):
	assert _create_hooks(monkeypatch, "echo up", "echo down") == (
		"echo up",
		"echo down",
		False,
	)


# --- joint lifecycle: running interface -> PATCH address -> restart (stubbed wg-quick) ---

_PEPPER = "p" * 40


def _create_running_interface(wg_env, conn, monkeypatch, post_up=None, post_down=None):
	from app.api import wireguard_config as wc
	from app.api import wireguard_interfaces_crud as crud
	from app.db.sqlite_interfaces import create_interface, get_interface
	from app.utils.vault import encrypt

	wi, _wu, _fake, conf_dir = wg_env
	monkeypatch.setattr(crud, "_get_default_route_iface", lambda: "ens3")
	hook_up, hook_down, auto = crud._resolve_create_hooks(post_up, post_down, "10.13.13.0/24", None)
	key = encrypt("A" * 43 + "=", _PEPPER)
	create_interface(
		conn,
		name="wg0",
		private_key=key,
		public_key="pub",
		address="10.13.13.1/24",
		listen_port=51820,
		post_up=hook_up,
		post_down=hook_down,
		hooks_auto=auto,
	)
	wc.write_interface_config(
		config_path=conf_dir,
		name="wg0",
		private_key=key,
		address="10.13.13.1/24",
		listen_port=51820,
		dns=None,
		post_up=hook_up,
		post_down=hook_down,
		conn=conn,
		pepper=_PEPPER,
	)
	assert asyncio.run(wi.interface_up("wg0", None, None)).status
	return get_interface(conn, "wg0"), key


def _patch_address(conn, conf_dir, iface, key, address):
	from app.api import wireguard_interfaces_crud as crud
	from app.db.sqlite_interfaces import get_interface

	post_up, post_down, auto = crud._resolve_update_hooks(iface, crud.InterfaceUpdate(address=address), address, iface["address6"])
	crud._update_interface_sync(
		conn,
		name="wg0",
		config_path=conf_dir,
		private_key=key,
		pepper=_PEPPER,
		address=address,
		address6=iface["address6"],
		listen_port=iface["listen_port"],
		dns=iface["dns"],
		post_up=post_up,
		post_down=post_down,
		hooks_auto=auto,
		show_on_dashboard=None,
	)
	return get_interface(conn, "wg0")


def test_running_interface_patch_address_then_restart_swaps_default_nat(wg_env, conn, monkeypatch):
	wi, _wu, fake, conf_dir = wg_env
	iface, key = _create_running_interface(wg_env, conn, monkeypatch)
	assert iface["hooks_auto"] == 1
	assert "10.13.13.0/24" in iface["post_up"]

	patched = _patch_address(conn, conf_dir, iface, key, "10.20.0.1/24")
	assert patched["hooks_auto"] == 1
	assert "10.20.0.0/24" in patched["post_up"] and "10.13.13.0/24" not in patched["post_up"]
	# The PATCH rewrote the live config, but the running interface still holds the old rules.
	assert "10.20.0.0/24" in (conf_dir / "wg0.conf").read_text()

	asyncio.run(wi.interface_restart("wg0", None, None))

	assert [(action, name) for action, name, _ in fake.executed] == [
		("up", "wg0"),
		("down", "wg0"),
		("up", "wg0"),
	]
	up_old, down_old, up_new = (entry[2] for entry in fake.executed)
	assert "10.13.13.0/24" in up_old and "10.13.13.0/24" in down_old
	assert "10.20.0.0/24" not in down_old
	assert "10.20.0.0/24" in up_new and "10.13.13.0/24" not in up_new
	assert "wg0" in fake.active


def test_running_interface_with_single_custom_hook_keeps_it_across_patch_and_restart(wg_env, conn, monkeypatch):
	wi, _wu, fake, conf_dir = wg_env
	hook = "iptables -A FORWARD -i wg0 -j ACCEPT"
	iface, key = _create_running_interface(wg_env, conn, monkeypatch, post_up=hook)
	assert (iface["post_up"], iface["post_down"], iface["hooks_auto"]) == (
		hook,
		None,
		0,
	)

	patched = _patch_address(conn, conf_dir, iface, key, "10.20.0.1/24")
	assert (patched["post_up"], patched["post_down"], patched["hooks_auto"]) == (
		hook,
		None,
		0,
	)

	asyncio.run(wi.interface_restart("wg0", None, None))
	conf = (conf_dir / "wg0.conf").read_text()
	assert f"PostUp = {hook}" in conf
	assert "MASQUERADE" not in conf
	assert [entry[0] for entry in fake.executed] == ["up", "down", "up"]
	assert all("MASQUERADE" not in entry[2] for entry in fake.executed)


def test_timed_out_up_that_took_effect_commits_the_new_snapshot(wg_env):
	wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("OLD"))
	asyncio.run(wi.interface_up("wg0", None, None))
	asyncio.run(wi.interface_down("wg0", None, None))
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	fake.up_timeout_applies = True
	with pytest.raises(TimeoutError):
		asyncio.run(wu.wg_quick_up("wg0", fake, conf_dir))
	assert wu.applied_snapshot_path("wg0", conf_dir).read_text() == _conf("NEW")


def test_timed_out_up_that_did_not_start_leaves_no_snapshot(wg_env):
	_wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	wu.commit_applied_snapshot("wg0", _conf("STALE").encode(), conf_dir)
	fake.up_timeout_applies = False
	with pytest.raises(TimeoutError):
		asyncio.run(wu.wg_quick_up("wg0", fake, conf_dir))
	assert not wu.has_applied_snapshot("wg0", conf_dir)


def test_failed_up_with_unknown_state_keeps_the_existing_snapshot(wg_env):
	_wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	wu.commit_applied_snapshot("wg0", _conf("OLD").encode(), conf_dir)
	fake.up_timeout_applies = False
	original = fake.__call__

	async def _no_state(*args):
		if args[:3] == ("wg", "show", "interfaces"):
			raise TimeoutError("wg show timed out")
		return await original(*args)

	with pytest.raises(TimeoutError):
		asyncio.run(wu.wg_quick_up("wg0", _no_state, conf_dir))
	assert wu.applied_snapshot_path("wg0", conf_dir).read_text() == _conf("OLD")


def test_snapshot_survives_an_app_restart_while_the_interface_runs(wg_env):
	wi, wu, fake, conf_dir = wg_env
	(conf_dir / "wg0.conf").write_text(_conf("OLD"))
	asyncio.run(wi.interface_up("wg0", None, None))
	# A new process only reads state: the interface still runs, so the snapshot is untouched
	# and a later down still uses it (startup skips running interfaces, see main._start_one).
	(conf_dir / "wg0.conf").write_text(_conf("REGENERATED"))
	assert wu.wg_quick_down_target("wg0", conf_dir) == str(wu.applied_snapshot_path("wg0", conf_dir))
	asyncio.run(wi.interface_down("wg0", None, None))
	assert fake.executed[-1] == ("down", "wg0", "OLD")


def _patch_main_run_command(monkeypatch, fake, *, up_fails_but_starts=False):
	import types

	from app import main

	async def _run(binary, *args, timeout=None):
		name = Path(str(binary)).name
		if name == "wg-quick" and up_fails_but_starts and args[0] == "up":
			fake.active.add(args[1])
			return types.SimpleNamespace(returncode=1, stdout="", stderr="up failed late")
		code, out, err = await fake(name, *args)
		return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)

	monkeypatch.setattr(main, "run_command", _run)
	return main


def test_startup_timeout_with_interface_up_commits_snapshot_and_reports_started(wg_env, monkeypatch):
	_wi, wu, fake, conf_dir = wg_env
	main = _patch_main_run_command(monkeypatch, fake)
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	fake.up_timeout_applies = True
	assert asyncio.run(main._start_wg_interface("wg0")) == "wg0"
	assert wu.applied_snapshot_path("wg0", conf_dir).read_text() == _conf("NEW")


def test_startup_timeout_with_interface_down_leaves_no_snapshot(wg_env, monkeypatch):
	_wi, wu, fake, conf_dir = wg_env
	main = _patch_main_run_command(monkeypatch, fake)
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	wu.commit_applied_snapshot("wg0", _conf("STALE").encode(), conf_dir)
	fake.up_timeout_applies = False
	assert asyncio.run(main._start_wg_interface("wg0")) is None
	assert not wu.has_applied_snapshot("wg0", conf_dir)


def test_startup_failed_up_that_took_effect_is_reported_started_for_shutdown(wg_env, monkeypatch):
	_wi, wu, fake, conf_dir = wg_env
	main = _patch_main_run_command(monkeypatch, fake, up_fails_but_starts=True)
	(conf_dir / "wg0.conf").write_text(_conf("NEW"))
	assert asyncio.run(main._start_wg_interface("wg0")) == "wg0"
	assert wu.applied_snapshot_path("wg0", conf_dir).read_text() == _conf("NEW")


def test_interface_address_cannot_smuggle_config_lines():
	from fastapi import HTTPException

	from app.api.wireguard_interfaces_crud import _validate_interface_addresses

	with pytest.raises(HTTPException):
		_validate_interface_addresses("10.0.0.1/24", "fd00::1%x\nPostUp = id\n#/64")


def test_zone_id_line_breaks_are_rejected_in_peer_values():
	from pydantic import ValidationError

	from app.models.peers import PeerUpdate

	injected = "fe80::%x\nPostUp = id/64"
	for field, value in (("allowed_ips", injected), ("endpoint", "[fe80::1%x\nPostUp = id]:51820")):
		with pytest.raises(ValidationError):
			PeerUpdate(**{field: value})


def test_config_writer_rejects_a_stored_value_with_a_line_break(tmp_path):
	import sqlite3

	from app.api import wireguard_config as wc
	from app.utils.vault import encrypt

	conn = sqlite3.connect(":memory:")
	conn.row_factory = sqlite3.Row
	conn.execute("CREATE TABLE peers (id, public_key, preshared_key, peer_address, allowed_ips, allowed_ips_mode, client_isolation, is_enabled, interface)")
	conn.execute("INSERT INTO peers VALUES (1, 'pub', NULL, '10.0.0.2/32\nPostUp = id', '', 'full', 0, 1, 'wg0')")
	with pytest.MonkeyPatch.context() as patcher:
		patcher.setattr(wc, "get_all_tunnel_peer_ids", lambda _conn: set())
		with pytest.raises(wc.ConfigWriteError):
			wc.write_interface_config(tmp_path, "wg0", encrypt("key", "p" * 32), "10.0.0.1/24", 51820, None, None, None, conn, pepper="p" * 32)
	conn.close()
	assert not (tmp_path / "wg0.conf").exists()
