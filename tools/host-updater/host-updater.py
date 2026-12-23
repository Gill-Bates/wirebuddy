#!/usr/bin/env python3
#
# tools/host-updater/host-updater.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Host-side digest updater for explicitly enrolled WireBuddy Compose hosts.

It runs on the host, outside the WireBuddy container, and replaces only the
selected Compose service with a digest-pinned image of the tracked tag.

    python host-updater.py check-config --config enrolment.toml
    python host-updater.py run --config enrolment.toml --target <name>
    python host-updater.py fleet --config enrolment.toml
    python host-updater.py resume --config enrolment.toml

Exit codes: 0 success or no-op, 1 failed and recovered, 2 configuration error,
3 digest quarantined, 4 recovery failed (manual intervention), 5 fleet paused,
75 another run holds the lock.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EX_FAILED = 1
EX_CONFIG = 2
EX_HELD = 3
EX_HALTED = 4
EX_PAUSED = 5
EX_BUSY = 75

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
BUILD_RE = re.compile(r"-build\.(\d+)$")
ROLES = ("master", "node")

# Replaced by tests so that bounded waits do not take real time.
_sleep: Callable[[float], None] = time.sleep


class UpdaterError(Exception):
	"""A step failed; the message carries the reason, never a secret."""

	def __init__(self, message: str, code: int = EX_FAILED) -> None:
		super().__init__(message)
		self.code = code


@dataclass(frozen=True)
class Target:
	name: str
	role: str
	docker: str
	compose_files: tuple[str, ...]
	project_dir: str
	service: str
	container: str
	image: str
	track: str
	platform: str
	override_file: str
	data_dir: str
	snapshot_dir: str
	snapshot_keep: int
	encrypt_command: tuple[str, ...]
	decrypt_command: tuple[str, ...]
	role_check_command: tuple[str, ...]
	evidence_command: tuple[str, ...]
	data_compat_command: tuple[str, ...]
	ready_timeout: float
	ready_interval: float
	check_timeout: float
	state_dir: str


@dataclass(frozen=True)
class Settings:
	state_dir: str
	targets: dict[str, Target]
	fleet: tuple[tuple[str, tuple[str, ...]], ...]
	canary_soak: float


@dataclass(frozen=True)
class Desired:
	digest: str
	ref: str
	generation: str


def log(level: str, message: str) -> None:
	print(f"[{level.upper()}] {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- configuration


def _strings(raw: dict[str, Any], key: str, *, required: bool = False) -> tuple[str, ...]:
	value = raw.get(key, [])
	if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
		raise UpdaterError(f"{key} must be a list of non-empty strings", EX_CONFIG)
	if required and not value:
		raise UpdaterError(f"{key} is required", EX_CONFIG)
	return tuple(value)


def _text(raw: dict[str, Any], key: str, pattern: re.Pattern[str] | None = None, default: str | None = None) -> str:
	value = raw.get(key, default)
	if not isinstance(value, str) or not value or (pattern is not None and pattern.fullmatch(value) is None):
		raise UpdaterError(f"{key} is missing or invalid", EX_CONFIG)
	return value


def _path(raw: dict[str, Any], key: str) -> str:
	value = _text(raw, key)
	if not Path(value).is_absolute():
		raise UpdaterError(f"{key} must be an absolute path", EX_CONFIG)
	return value


def _number(raw: dict[str, Any], key: str, default: float) -> float:
	value = raw.get(key, default)
	if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
		raise UpdaterError(f"{key} must be a non-negative number", EX_CONFIG)
	return float(value)


def _target(raw: dict[str, Any], state_dir: str) -> Target:
	name = _text(raw, "name", NAME_RE)
	try:
		compose_files = _strings(raw, "compose_files", required=True)
		if not all(Path(item).is_absolute() for item in compose_files):
			raise UpdaterError("compose_files must be absolute paths", EX_CONFIG)
		role = _text(raw, "role")
		if role not in ROLES:
			raise UpdaterError(f"role must be one of {', '.join(ROLES)}", EX_CONFIG)
		keep = int(_number(raw, "snapshot_keep", 3))
		if keep < 1:
			raise UpdaterError("snapshot_keep must be at least 1", EX_CONFIG)
		return Target(
			name=name,
			role=role,
			docker=_text(raw, "docker", default="docker"),
			compose_files=compose_files,
			project_dir=str(raw.get("project_dir", "")),
			service=_text(raw, "service", NAME_RE),
			container=_text(raw, "container", NAME_RE),
			image=_text(raw, "image", IMAGE_RE),
			track=_text(raw, "track", TAG_RE),
			platform=_text(raw, "platform", re.compile(r"^linux/[a-z0-9]+(/[a-z0-9]+)?$")),
			override_file=_path(raw, "override_file"),
			data_dir=_path(raw, "data_dir"),
			snapshot_dir=_path(raw, "snapshot_dir"),
			snapshot_keep=keep,
			encrypt_command=_strings(raw, "encrypt_command", required=True),
			decrypt_command=_strings(raw, "decrypt_command", required=True),
			role_check_command=_strings(raw, "role_check_command", required=True),
			evidence_command=_strings(raw, "evidence_command"),
			data_compat_command=_strings(raw, "data_compat_command"),
			ready_timeout=_number(raw, "ready_timeout", 180),
			ready_interval=_number(raw, "ready_interval", 5),
			check_timeout=_number(raw, "check_timeout", 60),
			state_dir=state_dir,
		)
	except UpdaterError as exc:
		raise UpdaterError(f"target {name}: {exc}", EX_CONFIG) from exc


def load_settings(path: Path) -> Settings:
	try:
		with path.open("rb") as handle:
			raw = tomllib.load(handle)
	except (OSError, tomllib.TOMLDecodeError) as exc:
		raise UpdaterError(f"cannot read enrolment file {path}: {exc}", EX_CONFIG) from exc
	state_dir = _path(raw, "state_dir")
	entries = raw.get("target", [])
	if not isinstance(entries, list) or not entries:
		raise UpdaterError("no enrolled target: the owner has to fill [[target]] first", EX_CONFIG)
	targets: dict[str, Target] = {}
	for entry in entries:
		if not isinstance(entry, dict):
			raise UpdaterError("[[target]] must be a table", EX_CONFIG)
		target = _target(entry, state_dir)
		if target.name in targets:
			raise UpdaterError(f"duplicate target {target.name}", EX_CONFIG)
		targets[target.name] = target
	fleet: list[tuple[str, tuple[str, ...]]] = []
	for member in raw.get("fleet", []):
		if not isinstance(member, dict):
			raise UpdaterError("[[fleet]] must be a table", EX_CONFIG)
		fleet.append((_text(member, "name", NAME_RE), _strings(member, "run_command", required=True)))
	if len({name for name, _ in fleet}) != len(fleet):
		raise UpdaterError("duplicate fleet member", EX_CONFIG)
	return Settings(state_dir=state_dir, targets=targets, fleet=tuple(fleet), canary_soak=_number(raw, "canary_soak", 300))


# --------------------------------------------------------------------------- process and file helpers


def _run(
	command: Sequence[str],
	*,
	timeout: float = 600,
	env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
	try:
		return subprocess.run(  # noqa: S603 - argument list from the owner's enrolment file, no shell
			list(command),
			capture_output=True,
			text=True,
			timeout=timeout,
			check=False,
			env={**os.environ, **env} if env else None,
		)
	except (OSError, subprocess.SubprocessError) as exc:
		raise UpdaterError(f"{Path(command[0]).name} could not run ({exc.__class__.__name__})") from exc


def _atomic_write(path: Path, text: str, mode: int) -> None:
	path.parent.mkdir(parents=True, exist_ok=True)
	partial = path.with_name(f".{path.name}.partial")
	fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
	with os.fdopen(fd, "w", encoding="utf-8") as handle:
		handle.write(text)
		handle.flush()
		os.fsync(handle.fileno())
	partial.replace(path)


def _load_state(t: Target) -> dict[str, Any]:
	path = Path(t.state_dir) / f"{t.name}.json"
	try:
		state = json.loads(path.read_text(encoding="utf-8"))
	except FileNotFoundError:
		return {"current": None, "previous": None, "quarantine": [], "journal": None}
	except (OSError, json.JSONDecodeError) as exc:
		raise UpdaterError(f"state file {path} is unreadable; refusing to guess", EX_HALTED) from exc
	if not isinstance(state, dict):
		raise UpdaterError(f"state file {path} is malformed", EX_HALTED)
	return state


def _save_state(t: Target, state: dict[str, Any]) -> None:
	_atomic_write(Path(t.state_dir) / f"{t.name}.json", json.dumps(state, indent=2, sort_keys=True) + "\n", 0o600)


@contextlib.contextmanager
def _locked(t: Target) -> Iterator[None]:
	Path(t.state_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
	fd = os.open(Path(t.state_dir) / f"{t.name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
	try:
		try:
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		except BlockingIOError as exc:
			raise UpdaterError(f"another updater run holds the lock for {t.name}", EX_BUSY) from exc
		yield
	finally:
		os.close(fd)


# --------------------------------------------------------------------------- container engine and registry


@dataclass(frozen=True)
class Container:
	image: str
	status: str
	health: str
	image_id: str


def _docker(t: Target, *args: str, timeout: float = 600) -> subprocess.CompletedProcess[str]:
	return _run([t.docker, *args], timeout=timeout)


def _compose(t: Target, *args: str, with_override: bool = True) -> subprocess.CompletedProcess[str]:
	command = ["compose"]
	if t.project_dir:
		command += ["--project-directory", t.project_dir]
	files = (*t.compose_files, t.override_file) if with_override else t.compose_files
	for item in files:
		command += ["-f", item]
	return _docker(t, *command, *args)


def _require(result: subprocess.CompletedProcess[str], what: str) -> None:
	if result.returncode != 0:
		raise UpdaterError(f"{what} failed with exit code {result.returncode}")


def _inspect(t: Target) -> Container:
	fmt = "{{.Config.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.Image}}"
	result = _docker(t, "inspect", "--format", fmt, t.container, timeout=60)
	if result.returncode != 0:
		return Container("", "absent", "", "")
	parts = result.stdout.strip().split("|")
	if len(parts) != 4:
		raise UpdaterError("container inspection returned an unexpected format")
	return Container(*parts)


def _digest_of(reference: str) -> str:
	return reference.partition("@")[2]


def resolve_desired(t: Target) -> Desired:
	"""Resolve the tracked tag once to an index digest that carries this host's platform."""
	reference = f"{t.image}:{t.track}"
	result = _docker(t, "buildx", "imagetools", "inspect", reference, "--format", "{{json .Manifest}}", timeout=180)
	_require(result, f"registry lookup of {reference}")
	try:
		manifest = json.loads(result.stdout)
		digest = manifest["digest"]
		platforms = {f"{item['platform']['os']}/{item['platform']['architecture']}" for item in manifest["manifests"] if isinstance(item.get("platform"), dict)}
	except (ValueError, KeyError, TypeError) as exc:
		raise UpdaterError(f"registry lookup of {reference} returned no usable index") from exc
	if not isinstance(digest, str) or DIGEST_RE.fullmatch(digest) is None:
		raise UpdaterError(f"registry index of {reference} has no valid digest")
	if t.platform not in platforms:
		raise UpdaterError(f"{reference} has no {t.platform} image; refusing to deploy it")
	build = BUILD_RE.search(t.track)
	if t.evidence_command:
		_require(_run([*t.evidence_command, digest, reference], timeout=t.check_timeout), "build evidence check")
	return Desired(digest=digest, ref=f"{t.image}@{digest}", generation=build.group(1) if build else "unknown")


def _write_override(t: Target, image: str) -> None:
	# JSON is valid YAML; the file carries the image reference only, never a secret.
	_atomic_write(Path(t.override_file), json.dumps({"services": {t.service: {"image": image}}}, indent=2) + "\n", 0o644)


def _replace(t: Target, image: str) -> None:
	_write_override(t, image)
	_require(_compose(t, "up", "-d", "--no-deps", "--no-build", "--pull", "never", t.service), "service replacement")


# --------------------------------------------------------------------------- snapshot


def _pipeline(first: Sequence[str], second: Sequence[str], *, source: Path | None, sink: Path | None) -> None:
	"""Run `first | second`, reading `source` into the first and writing the second to `sink`."""
	src = source.open("rb") if source else None
	dst = sink.open("wb") if sink else None
	try:
		head = subprocess.Popen(list(first), stdin=src, stdout=subprocess.PIPE)  # noqa: S603 - owner-configured argument list
		tail = subprocess.Popen(list(second), stdin=head.stdout, stdout=dst)  # noqa: S603 - owner-configured argument list
		if head.stdout:
			head.stdout.close()
		tail_rc = tail.wait()
		head_rc = head.wait()
	except OSError as exc:
		raise UpdaterError(f"snapshot pipeline could not run ({exc.__class__.__name__})") from exc
	finally:
		for handle in (src, dst):
			if handle:
				handle.close()
	if head_rc != 0 or tail_rc != 0:
		raise UpdaterError(f"snapshot pipeline failed (exit codes {head_rc}, {tail_rc})")


def create_snapshot(t: Target, digest: str) -> str:
	"""Archive the stopped service's data directory (SQLite, config, TSDB) through the encryption command."""
	directory = Path(t.snapshot_dir)
	directory.mkdir(parents=True, exist_ok=True, mode=0o700)
	stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
	final = directory / f"{t.name}-{stamp}-{digest.removeprefix('sha256:')[:12]}.tar.enc"
	partial = final.with_name(f".{final.name}.partial")
	try:
		_pipeline(["tar", "-C", t.data_dir, "-cf", "-", "."], t.encrypt_command, source=None, sink=partial)
		if partial.stat().st_size == 0:
			raise UpdaterError("snapshot is empty")
		partial.chmod(0o600)
		partial.replace(final)
	finally:
		partial.unlink(missing_ok=True)
	return str(final)


def restore_snapshot(t: Target, snapshot: str) -> None:
	data = Path(t.data_dir)
	aside = data.with_name(f"{data.name}.failed-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}")
	data.rename(aside)
	data.mkdir(mode=0o700)
	_pipeline(t.decrypt_command, ["tar", "-C", str(data), "-xf", "-"], source=Path(snapshot), sink=None)
	log("info", f"Restored {snapshot}; the data written by the failed version is kept in {aside}.")


def _prune_snapshots(t: Target, keep_extra: str | None) -> None:
	files = sorted(Path(t.snapshot_dir).glob(f"{t.name}-*.tar.enc"))
	for old in files[: -t.snapshot_keep]:
		if str(old) != keep_extra:
			old.unlink(missing_ok=True)


# --------------------------------------------------------------------------- readiness and checks


def verify(t: Target) -> bool:
	"""Bounded readiness, then the role check (master: control plane and DNS; node: enrollment, heartbeat, tunnel)."""
	deadline = time.monotonic() + t.ready_timeout
	while True:
		state = _inspect(t)
		if state.status == "running" and state.health in {"", "healthy"}:
			break
		if time.monotonic() >= deadline:
			log("error", f"{t.container} did not become ready: status={state.status or 'unknown'} health={state.health or 'none'}.")
			return False
		_sleep(t.ready_interval)
	env = {"WIREBUDDY_UPDATER_ROLE": t.role, "WIREBUDDY_UPDATER_CONTAINER": t.container, "WIREBUDDY_UPDATER_TARGET": t.name}
	while True:
		result = _run(t.role_check_command, timeout=t.check_timeout, env=env)
		if result.returncode == 0:
			return True
		if time.monotonic() >= deadline:
			log("error", f"The {t.role} check kept failing (last exit code {result.returncode}).")
			return False
		_sleep(t.ready_interval)


# --------------------------------------------------------------------------- update flow


def _journal(t: Target, state: dict[str, Any], phase: str, **fields: Any) -> None:
	journal = state.get("journal") or {}
	journal.update(fields)
	journal["phase"] = phase
	state["journal"] = journal
	_save_state(t, state)


def _commit(t: Target, state: dict[str, Any]) -> None:
	journal = state["journal"]
	state["previous"] = journal["previous"]
	state["current"] = journal["desired"]
	state["journal"] = None
	_save_state(t, state)
	_prune_snapshots(t, None)
	log("info", f"{t.name} now runs {journal['desired']['ref']} (build generation {journal['desired']['generation']}).")


def _bring_up_previous(t: Target, previous: dict[str, Any]) -> None:
	_replace(t, previous["rollback_ref"])


def _recover(t: Target, state: dict[str, Any]) -> None:
	"""Resolve what an interrupted run left behind before any new attempt."""
	journal = state["journal"]
	phase = journal["phase"]
	log("warning", f"Found an interrupted run in phase '{phase}' for {journal['desired']['ref']}.")
	if phase == "rollback-failed":
		raise UpdaterError(f"an earlier recovery failed for {t.name}; fix the host, then delete {t.state_dir}/{t.name}.json's journal", EX_HALTED)
	if phase in {"pulled", "stopped", "snapshotted"}:
		if phase != "pulled":
			_bring_up_previous(t, journal["previous"])
		state["journal"] = None
		_save_state(t, state)
		return
	if verify(t):
		_commit(t, state)
		return
	_fail_and_recover(t, state, "readiness or role check failed after an interrupted replacement")


def _fail_and_recover(t: Target, state: dict[str, Any], reason: str) -> None:
	journal = state["journal"]
	digest = journal["desired"]["digest"]
	if digest not in state["quarantine"]:
		state["quarantine"].append(digest)
	_journal(t, state, "rolling-back")
	log("error", f"{reason}; quarantined {digest} and rolling back.")
	previous = journal["previous"]
	try:
		compatible = bool(t.data_compat_command) and (
			_run([*t.data_compat_command, previous["rollback_ref"], journal["desired"]["ref"]], timeout=t.check_timeout).returncode == 0
		)
		if compatible:
			log("info", "Data contract is compatible; restoring the previous image only.")
		else:
			log("warning", "No proven data compatibility; restoring the matching snapshot with the previous image.")
			_require(_compose(t, "stop", t.service, with_override=False), "service stop")
			restore_snapshot(t, journal["snapshot"])
		_bring_up_previous(t, previous)
		if not verify(t):
			raise UpdaterError("the previous version failed its checks after recovery")
	except (UpdaterError, OSError, KeyError) as exc:
		_journal(t, state, "rollback-failed")
		raise UpdaterError(f"recovery of {t.name} failed ({exc}); manual intervention required", EX_HALTED) from exc
	state["journal"] = None
	_save_state(t, state)
	raise UpdaterError(f"{reason}; {t.name} is back on the previous version", EX_FAILED)


def update_target(t: Target) -> int:
	with _locked(t):
		state = _load_state(t)
		state.setdefault("quarantine", [])
		if state.get("journal"):
			_recover(t, state)
		desired = resolve_desired(t)
		running = _inspect(t)
		if _digest_of(running.image) == desired.digest and running.status == "running":
			log("info", f"{t.name} already runs {desired.ref}; nothing to do.")
			return 0
		if desired.digest in state["quarantine"]:
			log("warning", f"{desired.digest} is quarantined after a failed rollout; holding {t.name} on the running version.")
			return EX_HELD
		log("info", f"Pulling {desired.ref} for {t.name}.")
		_require(_docker(t, "pull", desired.ref, timeout=1800), f"pull of {desired.ref}")
		previous = {
			"ref": running.image,
			"rollback_ref": running.image if "@" in running.image else running.image_id,
			"generation": (state.get("current") or {}).get("generation", "unknown"),
		}
		if not previous["rollback_ref"]:
			raise UpdaterError(f"{t.container} is not present; install it once with the Compose file before enrolling it")
		state["journal"] = None
		_journal(t, state, "pulled", desired=desired.__dict__, previous=previous)
		_require(_compose(t, "stop", t.service, with_override=False), "service stop")
		_journal(t, state, "stopped")
		try:
			snapshot = create_snapshot(t, desired.digest)
		except UpdaterError as exc:
			_bring_up_previous(t, previous)
			state["journal"] = None
			_save_state(t, state)
			raise UpdaterError(f"no recovery snapshot, replacement aborted: {exc}") from exc
		_journal(t, state, "snapshotted", snapshot=snapshot)
		try:
			_replace(t, desired.ref)
		except UpdaterError as exc:
			_journal(t, state, "replaced")
			_fail_and_recover(t, state, str(exc))
		_journal(t, state, "replaced")
		if not verify(t):
			_fail_and_recover(t, state, "the new version failed readiness or its role check")
		_commit(t, state)
		return 0


# --------------------------------------------------------------------------- fleet


def _paused_path(settings: Settings) -> Path:
	return Path(settings.state_dir) / "fleet-paused.json"


def run_fleet(settings: Settings) -> int:
	"""Canary first, then the remaining members serially; the first failure pauses the fleet."""
	if not settings.fleet:
		raise UpdaterError("no [[fleet]] members configured", EX_CONFIG)
	paused = _paused_path(settings)
	if paused.exists():
		log("warning", f"Fleet is paused ({paused.read_text(encoding='utf-8').strip()}); run 'resume' after investigating.")
		return EX_PAUSED
	for index, (name, command) in enumerate(settings.fleet):
		log("info", f"Fleet member {name}{' (canary)' if index == 0 else ''}.")
		result = _run(command, timeout=7200)
		if result.returncode != 0:
			record = {"member": name, "exit_code": result.returncode, "at": datetime.now(UTC).isoformat()}
			_atomic_write(paused, json.dumps(record) + "\n", 0o600)
			log("error", f"Fleet member {name} failed with exit code {result.returncode}; fleet paused.")
			return EX_PAUSED
		if index == 0 and len(settings.fleet) > 1:
			_sleep(settings.canary_soak)
	return 0


# --------------------------------------------------------------------------- entry point


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description="Digest updater for enrolled WireBuddy hosts.")
	parser.add_argument("command", choices=("run", "fleet", "resume", "check-config"))
	parser.add_argument("--config", type=Path, required=True, help="enrolment file (TOML)")
	parser.add_argument("--target", help="target name for 'run'")
	args = parser.parse_args(argv)
	try:
		settings = load_settings(args.config)
		if args.command == "check-config":
			log("info", f"{len(settings.targets)} target(s), {len(settings.fleet)} fleet member(s) valid.")
			return 0
		if args.command == "resume":
			_paused_path(settings).unlink(missing_ok=True)
			return 0
		if args.command == "fleet":
			return run_fleet(settings)
		if args.target not in settings.targets:
			raise UpdaterError("--target must name an enrolled target", EX_CONFIG)
		return update_target(settings.targets[args.target])
	except UpdaterError as exc:
		log("error", str(exc))
		return exc.code


if __name__ == "__main__":
	sys.exit(main())
