#!/usr/bin/env python3
#
# tests/test_utils_hardening.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Regression tests for assorted utility-layer correctness fixes."""

from __future__ import annotations

import json
from typing import Any

import pytest
from gillbates_github_release_checker import ReleaseHttpStatusError

from app.utils import version as version_mod
from app.utils.scheduler import Scheduler
from app.utils.vault import decrypt, encrypt, is_encrypted

# ─── vault payload parsing ───────────────────────────────────────────────────


_PEPPER = "x" * 40


def test_roundtrip_encrypt_decrypt():
	assert decrypt(encrypt("s3cret", _PEPPER), _PEPPER) == "s3cret"


def test_non_ascii_token_is_reported_as_a_corrupt_payload():
	"""Must not surface as a bare UnicodeEncodeError from the .encode() call."""
	payload = f"vault:2:{'ab' * 16}:tökén"
	with pytest.raises(ValueError, match="Corrupt vault payload"):
		decrypt(payload, _PEPPER)
	assert is_encrypted(payload) is False


def test_wrong_pepper_is_rejected():
	stored = encrypt("s3cret", _PEPPER)
	with pytest.raises(ValueError, match="Cannot decrypt secret"):
		decrypt(stored, "y" * 40)


# ─── version comparison and update cache ─────────────────────────────────────


def _reset_update_cache(monkeypatch, current: str) -> None:
	monkeypatch.setattr(version_mod, "_UPDATE_CHECK_CACHE", None)
	monkeypatch.setattr(version_mod, "_UPDATE_CHECK_TIME", 0.0)
	monkeypatch.setattr(version_mod, "_BLOCKED_UNTIL", 0.0)
	monkeypatch.setattr(version_mod, "get_version", lambda: current)


def _release_transport(payload: dict):
	body = json.dumps(payload).encode()
	return lambda url, user_agent: body


_REAL_FETCH = version_mod.fetch_latest_release


def _check_with(monkeypatch, transport):
	monkeypatch.setattr(
		version_mod,
		"fetch_latest_release",
		lambda *a, **kw: _REAL_FETCH(*a, **{**kw, "transport": transport}),
	)
	return version_mod.check_for_updates(force=True)


def test_update_check_reports_newer_release(monkeypatch):
	_reset_update_cache(monkeypatch, "1.6.0")
	url = "https://github.com/Gill-Bates/wirebuddy/releases/tag/v1.7.0"
	result = _check_with(
		monkeypatch,
		_release_transport({"tag_name": "v1.7.0", "html_url": url, "body": "notes"}),
	)
	assert result["update_available"] is True
	assert result["latest_version"] == "1.7.0"
	assert result["release_url"] == url
	assert result["release_notes"] == "notes"
	assert result["error"] is None


def test_update_check_prerelease_is_superseded_by_final_release(monkeypatch):
	_reset_update_cache(monkeypatch, "1.8.0-rc.1")
	result = _check_with(monkeypatch, _release_transport({"tag_name": "v1.8.0"}))
	assert result["update_available"] is True


@pytest.mark.parametrize("tag", ["1.6.0", "1.6", "v1.5.0"])
def test_update_check_reports_no_update_for_same_or_older_release(monkeypatch, tag):
	_reset_update_cache(monkeypatch, "1.6.0")
	result = _check_with(monkeypatch, _release_transport({"tag_name": tag}))
	assert result["update_available"] is False
	assert result["error"] is None


def test_update_check_maps_failures_to_error_text(monkeypatch):
	_reset_update_cache(monkeypatch, "1.6.0")

	def status_error(url, user_agent):
		raise ReleaseHttpStatusError(503)

	def timeout(url, user_agent):
		raise TimeoutError

	def fresh(transport):
		_reset_update_cache(monkeypatch, "1.6.0")
		return _check_with(monkeypatch, transport)["error"]

	assert fresh(status_error) == "GitHub API error: 503"
	assert fresh(timeout) == "Connection timeout"
	assert fresh(_release_transport({"tag_name": "garbage"})).startswith("Invalid response:")


def _clocked_transport(monkeypatch, current: str = "1.6.0"):
	"""Controllable clock and transport; `outcome[0]` is a payload or the exception to raise."""
	_reset_update_cache(monkeypatch, current)
	clock = [10_000.0]
	calls: list[float] = []
	outcome: list[Any] = [{"tag_name": "v1.7.0"}]

	def transport(url, user_agent):
		calls.append(clock[0])
		if isinstance(outcome[0], Exception):
			raise outcome[0]
		return json.dumps(outcome[0]).encode()

	monkeypatch.setattr(version_mod.time, "monotonic", lambda: clock[0])
	monkeypatch.setattr(version_mod, "fetch_latest_release", lambda *a, **kw: _REAL_FETCH(*a, **{**kw, "transport": transport}))
	return clock, calls, outcome


@pytest.mark.parametrize(("status", "retry_after", "wait"), [(403, 1800.0, 1800.0), (429, None, 900.0)])
def test_rate_limited_update_check_sends_nothing_until_the_retry_time(monkeypatch, status, retry_after, wait):
	clock, calls, outcome = _clocked_transport(monkeypatch)
	outcome[0] = ReleaseHttpStatusError(status, retry_after=retry_after)
	version_mod.check_for_updates(force=True)

	clock[0] += wait - 1
	assert version_mod.check_for_updates(force=True)["error"] == f"GitHub API error: {status}"
	version_mod.check_for_updates()
	assert len(calls) == 1

	clock[0] += 3600
	version_mod.check_for_updates(force=True)
	assert len(calls) == 2


def test_forced_update_check_is_limited_and_failures_keep_the_last_success(monkeypatch):
	clock, calls, outcome = _clocked_transport(monkeypatch)
	version_mod.check_for_updates()
	clock[0] += 59
	version_mod.check_for_updates(force=True)
	assert len(calls) == 1

	outcome[0] = ReleaseHttpStatusError(503)
	clock[0] += 3600
	failed = version_mod.check_for_updates()
	assert (failed["latest_version"], failed["error"]) == ("1.7.0", None)
	version_mod.check_for_updates()
	assert len(calls) == 2


def test_update_check_cache_is_not_mutable_by_callers(monkeypatch):
	"""A caller editing the returned dict must not poison later cache hits."""
	monkeypatch.setattr(version_mod, "_UPDATE_CHECK_CACHE", None)
	monkeypatch.setattr(version_mod, "_UPDATE_CHECK_TIME", 0.0)
	monkeypatch.setattr(version_mod, "get_version", lambda: "dev")

	first = version_mod.check_for_updates()
	first["latest_version"] = "9.9.9-tampered"

	assert version_mod.check_for_updates()["latest_version"] != "9.9.9-tampered"


# ─── scheduler job validation ────────────────────────────────────────────────


async def _noop() -> None:
	return None


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 0.5, -1.0])
def test_rejects_invalid_interval(bad):
	with pytest.raises(ValueError, match="interval_seconds"):
		Scheduler().add("job", bad, _noop)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1.0])
def test_rejects_invalid_initial_delay(bad):
	with pytest.raises(ValueError, match="initial_delay"):
		Scheduler().add("job", 60.0, _noop, initial_delay=bad)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 0.0, -1.0])
def test_rejects_invalid_timeout(bad):
	with pytest.raises(ValueError, match="timeout"):
		Scheduler().add("job", 60.0, _noop, timeout=bad)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), -0.01, 0.51, 1.0])
def test_rejects_invalid_jitter_pct(bad):
	"""An out-of-range jitter_pct must not reach random.uniform(-range, range)."""
	with pytest.raises(ValueError, match="jitter_pct"):
		Scheduler().add("job", 60.0, _noop, jitter_pct=bad)


@pytest.mark.parametrize("ok", [0.0, 0.1, 0.5])
def test_accepts_boundary_jitter_pct(ok):
	scheduler = Scheduler()
	scheduler.add("job", 60.0, _noop, jitter_pct=ok)
	assert scheduler.get_status()[0]["name"] == "job"


def test_accepts_a_valid_job():
	scheduler = Scheduler()
	scheduler.add("job", 60.0, _noop, initial_delay=5.0, timeout=30.0, jitter_pct=0.1)
	assert [s["name"] for s in scheduler.get_status()] == ["job"]


def test_timeout_none_means_no_limit():
	scheduler = Scheduler()
	scheduler.add("job", 60.0, _noop, timeout=None)
	assert scheduler.get_status()[0]["name"] == "job"


def test_domain_lock_release_closes_fd_even_when_unlock_fails(tmp_path, monkeypatch):
	from app.api import acme

	fd = acme._acquire_domain_lock(tmp_path, "vpn.example.com")
	assert fd is not None
	fd_obj, _ = acme._domain_lock_fds[fd]

	def failing_flock(fileno, operation):
		raise OSError("unlock failed")

	monkeypatch.setattr(acme.fcntl, "flock", failing_flock)
	acme._release_domain_lock(fd)

	assert fd_obj.closed
	assert fd not in acme._domain_lock_fds


@pytest.mark.parametrize(
	("key", "valid"),
	[
		("A" * 43 + "=", True),
		("A" * 44, False),  # no padding
		("A" * 42 + "==", False),  # decodes to 31 bytes
		("not a key", False),
		("  " + "A" * 43 + "=  ", True),
	],
)
def test_is_valid_wg_key(key, valid):
	from app.api.wireguard_utils import is_valid_wg_key

	assert is_valid_wg_key(key) is valid


# --- SSRF address classes shared by the node host, DoT upstream and blocklist checks ---

_BLOCKED_ADDRESSES = [
	"127.0.0.1",
	"10.0.0.1",
	"169.254.169.254",
	"::1",
	"fc00::1",  # ULA fc00::/7
	"fd00::1",  # ULA fd00::/8
	"fe80::1",
	"::ffff:127.0.0.1",  # IPv4-mapped loopback
	"::ffff:10.0.0.1",
	"::ffff:169.254.169.254",
	"2002:7f00:1::1",  # 6to4 embedding 127.0.0.1
	"2002:0a00:0001::1",  # 6to4 embedding 10.0.0.1
	"2001:0:4136:e378:8000:63bf:f5ff:fffe",  # Teredo
	"64:ff9b:1::1",  # local-use NAT64
]
_ALLOWED_ADDRESSES = ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1111"]


@pytest.mark.parametrize("text", _BLOCKED_ADDRESSES)
def test_ssrf_address_checks_block_internal_classes(text):
	import ipaddress

	from app.api.nodes import _is_private_ip
	from app.utils.network import is_unsafe_outbound_address as _is_ip_unsafe

	addr = ipaddress.ip_address(text)
	assert _is_private_ip(addr)
	assert _is_ip_unsafe(addr)


@pytest.mark.parametrize("text", ["::ffff:224.0.0.1", "ff02::1", "64:ff9b::7f00:1", "0.0.0.0", "::"])  # noqa: S104  (SSRF fixtures, not a bind)
def test_ssrf_address_check_blocks_multicast_and_unspecified(text):
	import ipaddress

	from app.utils.network import is_unsafe_outbound_address as _is_ip_unsafe

	assert _is_ip_unsafe(ipaddress.ip_address(text))


@pytest.mark.parametrize("text", ["100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1", "64:ff9b::6440:1"])
def test_ssrf_guard_blocks_cgnat_but_node_host_check_allows_it(text):
	import ipaddress

	from app.api.nodes import _is_private_ip
	from app.utils.network import is_unsafe_outbound_address as _is_ip_unsafe

	addr = ipaddress.ip_address(text)
	assert _is_ip_unsafe(addr)
	# nodes.py only builds the master URL (Tailscale masters); NAT64 stays blocked there.
	assert _is_private_ip(addr) is text.startswith("64:ff9b")


def test_ssrf_guard_allows_public_neighbours_of_cgnat():
	import ipaddress

	from app.utils.network import is_unsafe_outbound_address as _is_ip_unsafe

	assert not _is_ip_unsafe(ipaddress.ip_address("100.128.0.1"))
	assert not _is_ip_unsafe(ipaddress.ip_address("100.63.255.255"))


@pytest.mark.parametrize("text", _ALLOWED_ADDRESSES)
def test_ssrf_address_checks_allow_public_addresses(text):
	import ipaddress

	from app.api.nodes import _is_private_ip
	from app.utils.network import is_unsafe_outbound_address as _is_ip_unsafe

	addr = ipaddress.ip_address(text)
	assert not _is_private_ip(addr)
	assert not _is_ip_unsafe(addr)


@pytest.mark.parametrize("text", [*_BLOCKED_ADDRESSES, "::ffff:224.0.0.1", "ff02::1", "64:ff9b::7f00:1"])
def test_dot_upstream_rejects_internal_addresses(text):
	from app.api.dns import _test_dot_server

	host = f"[{text}]" if ":" in text else text
	result = _test_dot_server(f"{host}@853#dns.example")
	assert result["error"] == "Private/reserved addresses not allowed"


def test_secret_temp_file_is_private_and_complete(tmp_path):
	import stat
	from pathlib import Path

	from app.api.wireguard_utils import write_secret_temp_file

	path = Path(write_secret_temp_file(tmp_path, b"k" * 100_000, suffix=".tmp"))
	assert path.read_bytes() == b"k" * 100_000
	assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_secret_temp_file_removed_on_write_failure(tmp_path, monkeypatch):
	import os

	from app.api.wireguard_utils import write_secret_temp_file

	def _boom(*_a, **_k):
		raise OSError("disk full")

	monkeypatch.setattr(os, "fchmod", _boom)
	with pytest.raises(OSError):
		write_secret_temp_file(tmp_path, b"secret")
	assert list(tmp_path.iterdir()) == []


def test_psk_temp_file_removed_when_runner_fails(tmp_path, monkeypatch):
	import asyncio
	import tempfile

	from app.api import wireguard_utils

	seen: list[str] = []

	async def _run(*args, **_k):
		seen.append(next(a for a in args if str(a).endswith(".key")))
		raise RuntimeError("wg crashed")

	monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
	monkeypatch.setattr(wireguard_utils, "run_wg_command", _run)
	with pytest.raises(RuntimeError):
		asyncio.run(wireguard_utils.wg_set_peer_with_psk("wg0", "pub", "10.0.0.2/32", "psk"))
	assert seen
	assert list(tmp_path.iterdir()) == []


def test_psk_temp_file_removed_when_caller_cancelled_during_write(tmp_path, monkeypatch):
	import asyncio
	import tempfile
	import threading

	from app.api import wireguard_utils

	write_started = threading.Event()
	gate = threading.Event()
	real_write = wireguard_utils.write_secret_temp_file

	def _slow_write(*args, **kwargs):
		write_started.set()
		gate.wait(5)
		return real_write(*args, **kwargs)

	async def _run(*_a, **_k):
		raise AssertionError("runner must not start after cancellation")

	monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
	monkeypatch.setattr(wireguard_utils, "write_secret_temp_file", _slow_write)
	monkeypatch.setattr(wireguard_utils, "run_wg_command", _run)

	async def _main():
		task = asyncio.ensure_future(wireguard_utils.wg_set_peer_with_psk("wg0", "pub", "10.0.0.2/32", "psk"))
		assert await asyncio.to_thread(write_started.wait, 5)
		task.cancel()
		with pytest.raises(asyncio.CancelledError):
			await task
		gate.set()

	# asyncio.run joins the default executor, so the worker has finished here.
	asyncio.run(_main())
	assert list(tmp_path.iterdir()) == []


def test_banner_text_links_to_the_release_repository(monkeypatch):
	from app.utils import banner, version

	captured: list[dict] = []
	monkeypatch.setattr(banner, "VERSION", "2.1.0")
	monkeypatch.setattr(banner, "print_app_banner", lambda *args, **kwargs: captured.append(kwargs))
	banner.print_banner()
	assert captured[0]["notes"] == [f"(C) 2026 by Gill-Bates (https://github.com/{version.GITHUB_REPO})"]
	assert captured[0]["release_repo"] == version.GITHUB_REPO


def test_next_delay_replaces_the_fixed_interval_and_keeps_failure_backoff(monkeypatch):
	"""A calendar rule decides the next run (no 24 h drift); a failure still waits for its backoff."""
	import asyncio

	from app.utils import scheduler as scheduler_mod

	monkeypatch.setattr(scheduler_mod, "_MIN_INTERVAL", 0.01)
	runs = {"ok": 0, "bad": 0}

	async def ok_job() -> None:
		runs["ok"] += 1

	async def bad_job() -> None:
		runs["bad"] += 1
		raise RuntimeError("boom")

	async def scenario() -> None:
		scheduler = Scheduler()
		scheduler.add("ok", 3600.0, ok_job, run_on_start=True, next_delay=lambda: 0.02)
		scheduler.add("bad", 3600.0, bad_job, run_on_start=True, next_delay=lambda: 0.02)
		await scheduler.start()
		await asyncio.sleep(0.4)
		await scheduler.stop_graceful()

	asyncio.run(scenario())

	assert runs["ok"] >= 3
	assert runs["bad"] == 1  # the 2 s failure backoff is a lower bound for the calendar delay


@pytest.mark.parametrize("task_name", ["update_blocklists", "maintain_tsdb", "run_scheduled_backup"])
def test_failed_scheduled_task_is_recorded_as_failure(task_name, monkeypatch, tmp_path):
	"""A task whose work raises must reach the scheduler as a failure, not as a success."""
	import asyncio
	from types import SimpleNamespace

	from app.api import backup as backup_api
	from app.dns import ingestion as dns_ingestion
	from app.dns import unbound as unbound_mod
	from app.dns.unbound_blocklist import BlocklistUpdateResult
	from app.tasks import scheduled

	def boom(*_args: Any, **_kwargs: Any) -> Any:
		raise RuntimeError("boom")

	async def failed_blocklist_update(*_args: Any, **_kwargs: Any) -> BlocklistUpdateResult:
		return BlocklistUpdateResult(False, 0, "download failed")

	ctx = SimpleNamespace(
		cfg=SimpleNamespace(
			db_path=str(tmp_path / "x.db"),
			tsdb_dir=tmp_path,
			dns_dir=tmp_path,
			data_dir=tmp_path,
			secret_key="k",
		)
	)
	monkeypatch.setattr(unbound_mod, "is_unbound_installed", lambda **_: True)
	monkeypatch.setattr(unbound_mod, "update_blocklists", failed_blocklist_update)
	monkeypatch.setattr(scheduled, "read_blocklist_enabled_sync", lambda _db: True)
	monkeypatch.setattr(
		scheduled,
		"load_blocklist_update_inputs_sync",
		lambda _db: (["https://example.invalid/l"], ""),
	)
	monkeypatch.setattr(scheduled, "read_tsdb_retention_plan_sync", boom)
	monkeypatch.setattr(dns_ingestion, "enforce_dns_log_retention", boom)
	monkeypatch.setattr(backup_api, "is_scheduled_backup_enabled", lambda _db: True)
	monkeypatch.setattr(backup_api, "run_scheduled_backup", boom)

	task = getattr(scheduled, task_name)

	async def job() -> None:
		await task(ctx)

	async def scenario() -> dict[str, Any]:
		scheduler = Scheduler()
		scheduler.add("job", 3600.0, job, run_on_start=True)
		await scheduler.start()
		await asyncio.sleep(0.2)
		status = scheduler.get_status()[0]
		await scheduler.stop_graceful()
		return dict(status)

	status = asyncio.run(scenario())

	assert status["fail_count"] == 1
	assert status["run_count"] == 0
	assert status["last_success"] is None


def test_stop_graceful_is_bounded_when_a_job_ignores_cancellation():
	"""A job that suppresses the first cancellation must not block shutdown."""
	import asyncio

	async def stubborn() -> None:
		try:
			await asyncio.sleep(3600)
		except asyncio.CancelledError:
			await asyncio.sleep(1.0)  # swallow the first cancellation, finish later

	async def scenario() -> float:
		scheduler = Scheduler()
		scheduler.add("stubborn", 3600.0, stubborn, run_on_start=True)
		await scheduler.start()
		await asyncio.sleep(0.1)
		loop = asyncio.get_running_loop()
		began = loop.time()
		await scheduler.stop_graceful(timeout=0.2)
		took = loop.time() - began
		assert scheduler._abandoned_tasks
		return took

	assert asyncio.run(scenario()) < 0.8


@pytest.mark.parametrize("text", ["224.0.0.1", "ff02::1", "240.0.0.1", "0.0.0.0", "::"])  # noqa: S104  (SSRF fixtures, not a bind)
def test_node_host_check_matches_shared_ssrf_guard(text):
	import ipaddress

	from app.api.nodes import _format_host_for_url, _is_private_ip

	addr = ipaddress.ip_address(text)
	assert _is_private_ip(addr)
	with pytest.raises(ValueError, match="not allowed"):
		_format_host_for_url(f"[{text}]" if ":" in text else text)


@pytest.mark.parametrize(
	("result_args", "expect_failure"),
	[
		((False, 120, "update incomplete; existing list retained"), True),
		((True, 0, "custom-only, runtime rules"), False),
	],
)
def test_scheduled_blocklist_update_follows_the_explicit_result(result_args, expect_failure, monkeypatch, tmp_path):
	"""A partial failure with a non-empty list fails the task; a valid empty update does not."""
	import asyncio
	from types import SimpleNamespace

	from app.dns import unbound as unbound_mod
	from app.dns.unbound_blocklist import BlocklistUpdateResult
	from app.tasks import scheduled

	async def update(*_args: Any, **_kwargs: Any) -> BlocklistUpdateResult:
		return BlocklistUpdateResult(*result_args)

	restarts: list[bool] = []

	async def restart() -> tuple[bool, str]:
		restarts.append(True)
		return True, "ok"

	ctx = SimpleNamespace(cfg=SimpleNamespace(db_path=tmp_path / "x.db"))
	monkeypatch.setattr(unbound_mod, "is_unbound_installed", lambda **_: True)
	monkeypatch.setattr(unbound_mod, "update_blocklists", update)
	monkeypatch.setattr(unbound_mod, "restart", restart)
	monkeypatch.setattr(scheduled, "read_blocklist_enabled_sync", lambda _db: True)
	monkeypatch.setattr(scheduled, "load_blocklist_update_inputs_sync", lambda _db: ([], ""))
	monkeypatch.setattr(scheduled, "should_unbound_run_sync", lambda _db: False)
	if expect_failure:
		with pytest.raises(RuntimeError, match="update incomplete"):
			asyncio.run(scheduled.update_blocklists(ctx))
	else:
		# A disabled DNS service must not be started by the job.
		asyncio.run(scheduled.update_blocklists(ctx))
		assert not restarts


def test_dns_rebuild_leaves_disabled_service_stopped(monkeypatch, tmp_path):
	import asyncio
	from types import SimpleNamespace

	from app.api import dns as dns_api

	restarts = []

	async def update(*_args, **_kwargs):
		return SimpleNamespace(ok=True, count=0, message="ok")

	async def restart() -> tuple[bool, str]:
		restarts.append(True)
		return True, "ok"

	monkeypatch.setattr(dns_api.unbound, "update_blocklists", update)
	monkeypatch.setattr(dns_api.unbound, "restart", restart)
	monkeypatch.setattr(dns_api, "get_config", lambda: SimpleNamespace(db_path=tmp_path / "x.db"))
	monkeypatch.setattr(dns_api, "should_unbound_run_sync", lambda _db: False)
	asyncio.run(dns_api._rebuild_dns_background([], ""))
	assert not restarts


@pytest.mark.parametrize("stop_ok, enabled_after", [(True, False), (False, True)])
def test_dns_stop_is_persisted_before_unbound_stops(monkeypatch, threadsafe_conn, stop_ok, enabled_after):
	import asyncio

	from fastapi import HTTPException

	from app.api import dns
	from app.db.sqlite_settings import get_dns_service_enabled

	async def _installed():
		return None

	async def _stop():
		# The watchdog reads the setting while the stop is still running.
		assert get_dns_service_enabled(threadsafe_conn) is False
		return stop_ok, "done"

	monkeypatch.setattr(dns, "_require_unbound_installed", _installed)
	call = dns._control_dns_service(threadsafe_conn, _stop, set_enabled=False)
	if stop_ok:
		asyncio.run(call)
	else:
		with pytest.raises(HTTPException):
			asyncio.run(call)
	assert get_dns_service_enabled(threadsafe_conn) is enabled_after
