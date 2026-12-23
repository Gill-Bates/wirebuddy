#!/usr/bin/env python3
#
# tests/test_host_updater.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Tests for the host-side digest updater (tools/host-updater/host-updater.py).

The container engine and the registry are faked by an executable `docker` stand-in
that records every call; no real Docker, registry or network access happens.
"""

from __future__ import annotations

import fcntl
import importlib.util
import json
import stat
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tools" / "host-updater" / "host-updater.py"

IMAGE = "example/wirebuddy"
NEW_DIGEST = "sha256:" + "a" * 64
OLD_IMAGE_ID = "sha256:" + "b" * 64
NEW_REF = f"{IMAGE}@{NEW_DIGEST}"

_FAKE_DOCKER = textwrap.dedent(
	"""\
	#!{python}
	import json, sys
	from pathlib import Path

	STATE = Path({state!r})
	state = json.loads(STATE.read_text())
	args = sys.argv[1:]
	state["calls"].append(args)
	rc = 0
	out = ""
	if args[:3] == ["buildx", "imagetools", "inspect"]:
		entry = state["registry"].get(args[3])
		if entry is None:
			rc = 1
		else:
			child = "sha256:" + "c" * 64
			platforms = [{{"os": p.split("/")[0], "architecture": p.split("/")[1]}} for p in entry["platforms"]]
			out = json.dumps({{"digest": entry["digest"], "manifests": [{{"platform": p, "digest": child}} for p in platforms]}})
	elif args[0] == "pull":
		rc = state["pull_rc"]
	elif args[0] == "inspect":
		box = state["container"]
		if box is None:
			rc = 1
		else:
			out = "|".join([box["image"], box["status"], box["health"], box["image_id"]])
	elif args[0] == "compose":
		if "stop" in args:
			state["container"]["status"] = "exited"
		elif "up" in args:
			override = [args[i + 1] for i, a in enumerate(args) if a == "-f"][-1]
			image = json.loads(Path(override).read_text())["services"]["wirebuddy"]["image"]
			bad = image in state["bad_images"]
			state["container"].update(image=image, status="restarting" if bad else "running", health="")
			if image == {new_ref!r} and state.get("migrate_dir"):
				(Path(state["migrate_dir"]) / "migrated").write_text("x")
	STATE.write_text(json.dumps(state))
	sys.stdout.write(out)
	sys.exit(rc)
	"""
)

_ROLE_CHECK = textwrap.dedent(
	"""\
	#!{python}
	import json, sys
	state = json.load(open({state!r}))
	sys.exit(1 if state["container"]["image"] in state["role_fail_images"] else 0)
	"""
)


def _load_module() -> Any:
	spec = importlib.util.spec_from_file_location("host_updater", _SCRIPT)
	assert spec is not None
	assert spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules["host_updater"] = module
	spec.loader.exec_module(module)
	return module


class Host:
	"""A fake host: engine state file, enrolment file and data directory."""

	def __init__(self, base: Path, module: Any, *, compat: bool = False) -> None:
		self.module = module
		self.base = base
		self.state_file = base / "engine.json"
		self.data = base / "data"
		self.data.mkdir()
		(self.data / "wirebuddy.db").write_text("original")
		self.state_file.write_text(
			json.dumps(
				{
					"calls": [],
					"pull_rc": 0,
					"bad_images": [],
					"role_fail_images": [],
					"migrate_dir": str(self.data),
					"registry": {f"{IMAGE}:1.2.3": {"digest": NEW_DIGEST, "platforms": ["linux/amd64", "linux/arm64"]}},
					"container": {"image": f"{IMAGE}:latest", "status": "running", "health": "", "image_id": OLD_IMAGE_ID},
				}
			)
		)
		fake = base / "docker"
		fake.write_text(_FAKE_DOCKER.format(python=sys.executable, state=str(self.state_file), new_ref=NEW_REF))
		fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
		check = base / "role-check"
		check.write_text(_ROLE_CHECK.format(python=sys.executable, state=str(self.state_file)))
		check.chmod(check.stat().st_mode | stat.S_IXUSR)
		self.snapshots = base / "snapshots"
		self.state_dir = base / "state"
		compat_line = 'data_compat_command = ["true"]' if compat else ""
		self.config = base / "enrolment.toml"
		self.config.write_text(
			textwrap.dedent(
				f"""\
				state_dir = "{self.state_dir}"
				canary_soak = 0

				[[target]]
				name = "master"
				role = "master"
				docker = "{fake}"
				compose_files = ["{base}/compose.yml"]
				service = "wirebuddy"
				container = "wirebuddy"
				image = "{IMAGE}"
				track = "1.2.3"
				platform = "linux/amd64"
				override_file = "{base}/compose.digest.json"
				data_dir = "{self.data}"
				snapshot_dir = "{self.snapshots}"
				encrypt_command = ["cat"]
				decrypt_command = ["cat"]
				role_check_command = ["{check}"]
				ready_timeout = 0.05
				ready_interval = 0
				{compat_line}
				"""
			)
		)

	def engine(self) -> dict[str, Any]:
		return json.loads(self.state_file.read_text())

	def edit(self, **changes: Any) -> None:
		state = self.engine()
		state.update(changes)
		self.state_file.write_text(json.dumps(state))

	def verbs(self) -> list[str]:
		"""The mutating engine calls, in order."""
		verbs = []
		for call in self.engine()["calls"]:
			if call[0] == "pull":
				verbs.append("pull")
			elif call[0] == "compose" and "stop" in call:
				verbs.append("stop")
			elif call[0] == "compose" and "up" in call:
				verbs.append("up")
		return verbs

	def run(self) -> int:
		return int(self.module.main(["run", "--config", str(self.config), "--target", "master"]))

	def saved(self) -> dict[str, Any]:
		return json.loads((self.state_dir / "master.json").read_text())


@pytest.fixture
def module(monkeypatch: pytest.MonkeyPatch) -> Any:
	loaded = _load_module()
	monkeypatch.setattr(loaded, "_sleep", lambda _seconds: None)
	return loaded


@pytest.fixture
def host(tmp_path: Path, module: Any) -> Host:
	return Host(tmp_path, module)


def test_same_digest_is_a_noop_without_restart_or_backup(host: Host) -> None:
	host.edit(container={"image": NEW_REF, "status": "running", "health": "", "image_id": OLD_IMAGE_ID})
	assert host.run() == 0
	assert host.verbs() == []
	assert not host.snapshots.exists()


def test_successful_update_pulls_before_stop_and_pins_the_digest(host: Host) -> None:
	assert host.run() == 0
	assert host.verbs() == ["pull", "stop", "up"]
	override = json.loads((host.base / "compose.digest.json").read_text())
	assert override == {"services": {"wirebuddy": {"image": NEW_REF}}}
	assert host.saved()["current"]["digest"] == NEW_DIGEST
	assert host.saved()["previous"]["rollback_ref"] == OLD_IMAGE_ID
	(snapshot,) = host.snapshots.iterdir()
	assert snapshot.stat().st_mode & 0o777 == 0o600
	assert host.run() == 0
	assert host.verbs() == ["pull", "stop", "up"]


def test_failed_pull_leaves_the_running_service_untouched(host: Host) -> None:
	host.edit(pull_rc=1)
	assert host.run() == 1
	assert host.verbs() == ["pull"]
	assert host.engine()["container"]["status"] == "running"
	assert not host.snapshots.exists()
	assert not (host.state_dir / "master.json").exists()


def test_missing_platform_is_refused_before_pulling(host: Host) -> None:
	host.edit(registry={f"{IMAGE}:1.2.3": {"digest": NEW_DIGEST, "platforms": ["linux/arm64"]}})
	assert host.run() == 1
	assert host.verbs() == []


@pytest.mark.parametrize("failure", ["readiness", "role-check"])
def test_failed_check_restores_snapshot_and_previous_image_and_quarantines(host: Host, failure: str) -> None:
	if failure == "readiness":
		host.edit(bad_images=[NEW_REF])
	else:
		host.edit(role_fail_images=[NEW_REF])
	assert host.run() == 1
	assert host.engine()["container"]["image"] == OLD_IMAGE_ID
	assert host.engine()["container"]["status"] == "running"
	assert (host.data / "wirebuddy.db").read_text() == "original"
	assert not (host.data / "migrated").exists()
	assert host.saved()["quarantine"] == [NEW_DIGEST]
	assert host.saved()["journal"] is None
	assert host.saved()["current"] is None


def test_compatible_data_contract_restores_the_image_only(tmp_path: Path, module: Any) -> None:
	host = Host(tmp_path, module, compat=True)
	host.edit(bad_images=[NEW_REF])
	assert host.run() == 1
	assert host.engine()["container"]["image"] == OLD_IMAGE_ID
	assert (host.data / "migrated").exists()
	assert not list(tmp_path.glob("data.failed-*"))


def test_quarantined_digest_is_not_retried(host: Host) -> None:
	host.edit(bad_images=[NEW_REF])
	assert host.run() == 1
	verbs_after_failure = host.verbs()
	assert host.run() == 3
	assert host.verbs() == verbs_after_failure


def test_failed_recovery_halts_until_the_owner_acts(host: Host) -> None:
	host.edit(bad_images=[NEW_REF, OLD_IMAGE_ID])
	assert host.run() == 4
	assert host.saved()["journal"]["phase"] == "rollback-failed"
	calls = len(host.engine()["calls"])
	assert host.run() == 4
	assert len(host.engine()["calls"]) == calls


def test_interrupted_run_after_stop_is_resumed_and_then_idempotent(host: Host) -> None:
	host.state_dir.mkdir()
	journal = {
		"phase": "stopped",
		"desired": {"digest": NEW_DIGEST, "ref": NEW_REF, "generation": "unknown"},
		"previous": {"ref": f"{IMAGE}:latest", "rollback_ref": OLD_IMAGE_ID, "generation": "unknown"},
	}
	(host.state_dir / "master.json").write_text(json.dumps({"current": None, "previous": None, "quarantine": [], "journal": journal}))
	host.edit(container={"image": f"{IMAGE}:latest", "status": "exited", "health": "", "image_id": OLD_IMAGE_ID})
	assert host.run() == 0
	assert host.verbs() == ["up", "pull", "stop", "up"]
	assert host.saved()["current"]["digest"] == NEW_DIGEST
	assert host.saved()["journal"] is None
	assert host.run() == 0
	assert host.verbs() == ["up", "pull", "stop", "up"]


def test_interrupted_run_after_replacement_is_verified_not_repeated(host: Host) -> None:
	host.state_dir.mkdir()
	journal = {
		"phase": "replaced",
		"desired": {"digest": NEW_DIGEST, "ref": NEW_REF, "generation": "unknown"},
		"previous": {"ref": f"{IMAGE}:latest", "rollback_ref": OLD_IMAGE_ID, "generation": "unknown"},
	}
	(host.state_dir / "master.json").write_text(json.dumps({"current": None, "previous": None, "quarantine": [], "journal": journal}))
	host.edit(container={"image": NEW_REF, "status": "running", "health": "", "image_id": OLD_IMAGE_ID})
	assert host.run() == 0
	assert host.verbs() == []
	assert host.saved()["current"]["digest"] == NEW_DIGEST


def test_second_run_holding_the_lock_backs_off(host: Host) -> None:
	host.state_dir.mkdir()
	with (host.state_dir / "master.lock").open("w") as handle:
		fcntl.flock(handle, fcntl.LOCK_EX)
		assert host.run() == 75
	assert host.verbs() == []


def test_empty_enrolment_is_a_configuration_error(tmp_path: Path, module: Any) -> None:
	config = tmp_path / "enrolment.toml"
	config.write_text(f'state_dir = "{tmp_path}/state"\n')
	assert module.main(["check-config", "--config", str(config)]) == 2


def test_fleet_runs_canary_first_and_a_failure_pauses_the_rest(tmp_path: Path, module: Any) -> None:
	order = tmp_path / "order"
	canary = f'["sh", "-c", "echo canary >> {order}; exit 1"]'
	second = f'["sh", "-c", "echo second >> {order}"]'
	config = tmp_path / "enrolment.toml"
	host = Host(tmp_path, module)
	config.write_text(host.config.read_text() + f'\n[[fleet]]\nname = "a"\nrun_command = {canary}\n\n[[fleet]]\nname = "b"\nrun_command = {second}\n')
	args = ["fleet", "--config", str(config)]
	assert module.main(args) == 5
	assert order.read_text() == "canary\n"
	assert module.main(args) == 5
	assert order.read_text() == "canary\n"
	assert module.main(["resume", "--config", str(config)]) == 0
	assert not (host.state_dir / "fleet-paused.json").exists()
