#!/usr/bin/env python3
#
# tools/private_wheels.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Ties the private gillbates-* wheels to uv.lock; the file is identical in every repository.

``requirements`` prints one pip requirement per locked package, pinned to the locked commit, and fails when
pyproject.toml pins another tag than the lock. ``expected`` prints the ``name==version`` lines of the locked packages
(the shared checker's --expected file) and fails on an empty set.
The wheel artifact ROOT holds the wheels in ``ROOT/wheels``, the shared checker in ``ROOT/checker`` and SHA256SUMS
beside them. ``seal ROOT`` writes SHA256SUMS for every file under ROOT except itself. ``verify ROOT`` fails unless
SHA256SUMS lists exactly the files under ROOT, each with its hash, ``ROOT/checker`` holds both checker files and
``ROOT/wheels`` passes ``wheels``. ``wheels DIR`` fails unless DIR holds exactly one wheel per locked package at
the locked version, whose METADATA names its own package and version; it prints the wheel paths.
``--lock`` can be repeated when one artifact serves several lock files: the set is their union, and locks that disagree
on a package fail. ``requirements`` compares one manifest with its own lock, so it is called once per manifest.
``imports SITE_PACKAGES`` imports every compiled module of the installed packages and fails when there is none.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import re
import sys
import tomllib
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
HASH_LIST = "SHA256SUMS"
WHEEL_DIR = "wheels"
CHECKER_DIR = "checker"
CHECKER_FILES = ("check_private_packages.py", "cython_packages.py")
HASH_LINE = re.compile(r"(?P<digest>[0-9a-f]{64})  (?P<name>\S+)")
DIRECT_REFERENCE = re.compile(r"\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*git\+[^@#\s]+@(?P<tag>[^#\s;]+)")


def _fail(message: str) -> NoReturn:
    raise ValueError(message)


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_packages(locks: Path | Sequence[Path], prefix: str) -> dict[str, dict[str, str]]:
    """Return name -> version, repository URL, subdirectory, tag and commit of every package with PREFIX in LOCKS."""
    found: dict[str, dict[str, str]] = {}
    for lock in [locks] if isinstance(locks, Path) else locks:
        for package in tomllib.loads(lock.read_text(encoding="utf-8")).get("package", []):
            name = package["name"]
            if not name.startswith(prefix):
                continue
            data = _locked_source(package)
            known = found.setdefault(name, data)
            if known != data:
                _fail(f"the lock files disagree on {name}: {known['tag']}#{known['commit']}, {data['tag']}#{data['commit']}")
    return found


def _locked_source(package: dict[str, Any]) -> dict[str, str]:
    name = package["name"]
    git = package.get("source", {}).get("git")
    if git is None:
        _fail(f"{name} is not locked from a git source")
    url, _, commit = git.partition("#")
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    if not commit or "subdirectory" not in query or "rev" not in query:
        _fail(f"{name}: git source lacks a commit, a subdirectory or a tag: {git}")
    return {
        "version": package["version"],
        "repository": f"{parts.scheme}://{parts.netloc}{parts.path}",
        "subdirectory": query["subdirectory"][0],
        "tag": query["rev"][0],
        "commit": commit,
    }


def pinned_tags(pyproject: Path, prefix: str) -> dict[str, str]:
    """Return the tag of each PREFIX package, from [tool.uv.sources] or a direct ``name @ git+URL@tag`` reference."""
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    tags = {
        _canonical(name): source["rev"]
        for name, source in data.get("tool", {}).get("uv", {}).get("sources", {}).items()
        if _canonical(name).startswith(prefix) and "rev" in source
    }
    project = data.get("project", {})
    requirements = list(project.get("dependencies", []))
    for group in (*project.get("optional-dependencies", {}).values(), *data.get("dependency-groups", {}).values()):
        requirements += [item for item in group if isinstance(item, str)]
    for requirement in requirements:
        match = DIRECT_REFERENCE.match(requirement)
        if match and _canonical(match["name"]).startswith(prefix):
            tags[_canonical(match["name"])] = match["tag"]
    return tags


def requirements(lock: Path | Sequence[Path], pyproject: Path, prefix: str) -> list[str]:
    packages = locked_packages(lock, prefix)
    if not packages:
        _fail(f"uv.lock holds no {prefix}* package")
    pins = pinned_tags(pyproject, prefix)
    stale = sorted(name for name, data in packages.items() if pins.get(name) != data["tag"])
    if stale or set(pins) != set(packages):
        _fail(f"pyproject.toml and uv.lock disagree on the {prefix}* tags: {stale or sorted(set(pins) ^ set(packages))}")
    return [
        f"{name} @ git+{data['repository']}@{data['commit']}#subdirectory={data['subdirectory']}"
        for name, data in sorted(packages.items())
    ]


def expected_distributions(lock: Path | Sequence[Path], prefix: str) -> list[str]:
    """Return one ``name==version`` line per locked PREFIX package for the shared checker's --expected file."""
    packages = locked_packages(lock, prefix)
    if not packages:
        _fail(f"uv.lock holds no {prefix}* package")
    return [f"{name}=={data['version']}" for name, data in sorted(packages.items())]


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _scan(root: Path) -> tuple[dict[str, Path], list[str]]:
    """Return the regular files under ROOT (the root SHA256SUMS excluded) and a problem per other entry."""
    files: dict[str, Path] = {}
    problems: list[str] = []
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            problems.append(f"{name} is a link or not a regular file")
        elif path.is_file() and name != HASH_LIST:
            files[name] = path
    return files, problems


def seal(root: Path) -> list[str]:
    """Write SHA256SUMS for every file under ROOT except itself and return its lines."""
    files, problems = _scan(root)
    if problems:
        _fail("; ".join(problems))
    if not files:
        _fail(f"{root} holds no file to seal")
    lines = [f"{_digest(path)}  {name}" for name, path in files.items()]
    (root / HASH_LIST).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines


def _safe_name(name: str) -> bool:
    return not name.startswith("/") and "\\" not in name and all(part not in ("", ".", "..") for part in name.split("/"))


def check_hash_list(root: Path) -> list[str]:
    """Return the problems between ROOT and its SHA256SUMS, in both directions."""
    listing = root / HASH_LIST
    if listing.is_symlink() or not listing.is_file():
        return [f"{HASH_LIST} is missing in {root}"]
    listed: dict[str, str] = {}
    present, problems = _scan(root)
    for number, line in enumerate(listing.read_text(encoding="utf-8").splitlines(), 1):
        match = HASH_LINE.fullmatch(line)
        if match is None or not _safe_name(match["name"]):
            problems.append(f"{HASH_LIST} line {number} is malformed")
        elif match["name"] in listed:
            problems.append(f"{match['name']} is listed twice")
        else:
            listed[match["name"]] = match["digest"]
    for name, digest in sorted(listed.items()):
        if name not in present:
            problems.append(f"{name} is listed but missing")
        elif _digest(present[name]) != digest:
            problems.append(f"{name} does not match its hash")
    problems += [f"{name} is not listed in {HASH_LIST}" for name in sorted(set(present) - set(listed))]
    return problems


def _metadata(text: str) -> tuple[str, str]:
    name = re.search(r"^Name: (\S+)$", text, re.MULTILINE)
    version = re.search(r"^Version: (\S+)$", text, re.MULTILINE)
    return (_canonical(name[1]) if name else "", version[1] if version else "")


def _wheel_metadata(path: Path) -> tuple[str, str] | None:
    """Return the (name, version) a wheel's own METADATA declares, or None when it has none."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
            return _metadata(archive.read(names[0]).decode("utf-8", "replace")) if len(names) == 1 else None
    except zipfile.BadZipFile:
        return None


def verify(root: Path, lock: Path | Sequence[Path], prefix: str) -> list[str]:
    """Return the wheel paths of ROOT; raise unless every file matches SHA256SUMS and the wheels are the locked set."""
    problems = check_hash_list(root)
    problems += [
        f"{CHECKER_DIR}/{name} is missing"
        for name in CHECKER_FILES
        if not (root / CHECKER_DIR / name).is_file() or (root / CHECKER_DIR / name).is_symlink()
    ]
    try:
        paths = wheels(root / WHEEL_DIR, lock, prefix)
    except ValueError as error:
        problems.append(str(error))
    if problems:
        _fail("; ".join(problems))
    return paths


def wheels(directory: Path, lock: Path | Sequence[Path], prefix: str) -> list[str]:
    """Return the wheel paths of DIRECTORY; raise unless they are exactly the locked set."""
    expected = {name: data["version"] for name, data in locked_packages(lock, prefix).items()}
    if not expected:
        _fail(f"uv.lock holds no {prefix}* package")
    name_pattern = re.compile(
        rf"(?P<name>{re.escape(prefix.replace('-', '_'))}[A-Za-z0-9_]+)-(?P<version>[^-]+)-[^-]+-[^-]+-[^-]+\.whl"
    )
    seen: dict[str, tuple[str, Path]] = {}
    problems: list[str] = []
    if not directory.is_dir():
        _fail(f"{directory} does not exist")
    entries = sorted(directory.iterdir())
    accepted = [path for path in entries if path.suffix == ".whl" and path.is_file() and not path.is_symlink()]
    problems += [f"unexpected entry {path.name}" for path in entries if path not in accepted]
    for path in accepted:
        match = name_pattern.fullmatch(path.name)
        if match is None:
            problems.append(f"unexpected wheel {path.name}")
            continue
        name = match["name"].replace("_", "-")
        if name in seen:
            problems.append(f"duplicate wheel for {name}")
        seen[name] = (match["version"], path)
        declared = _wheel_metadata(path)
        if declared is None:
            problems.append(f"{path.name}: no readable METADATA")
        elif declared != (name, match["version"]):
            problems.append(f"{path.name}: METADATA declares {declared[0]} {declared[1]}")
    for name, version in expected.items():
        if name not in seen:
            problems.append(f"missing wheel for {name}=={version}")
        elif seen[name][0] != version:
            problems.append(f"{name}: wheel {seen[name][0]} but uv.lock locks {version}")
    problems += [f"wheel for {name} is not in uv.lock" for name in sorted(set(seen) - set(expected))]
    if problems:
        _fail("; ".join(problems))
    return [str(path) for _, path in sorted(seen.values(), key=lambda item: item[1].name)]


def native_modules(site_packages: Path, prefix: str) -> list[str]:
    """Return the dotted module name of every compiled module inside the installed PREFIX packages."""
    root = prefix.replace("-", "_")
    modules = []
    for path in sorted(site_packages.glob(f"{root}*/**/*.so")):
        relative = path.relative_to(site_packages)
        modules.append(".".join((*relative.parts[:-1], relative.name.split(".")[0])))
    return modules


def imports(site_packages: Path, prefix: str) -> list[str]:
    """Import every compiled module of the installed PREFIX packages; raise when none exists or one fails."""
    modules = native_modules(site_packages, prefix)
    if not modules:
        _fail(f"no compiled {prefix}* module found in {site_packages}")
    failed = []
    for module in modules:
        try:
            importlib.import_module(module)
        except Exception as error:
            failed.append(f"{module}: {type(error).__name__}: {error}")
    if failed:
        _fail("; ".join(failed))
    return modules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", type=Path, action="append", help="repeatable; default: the uv.lock of the repository")
    parser.add_argument("--pyproject", type=Path, default=ROOT / "pyproject.toml")
    parser.add_argument("--prefix", default="gillbates-", help="name prefix of the private packages")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("requirements")
    commands.add_parser("seal").add_argument("directory", type=Path)
    commands.add_parser("verify").add_argument("directory", type=Path)
    commands.add_parser("wheels").add_argument("directory", type=Path)
    commands.add_parser("expected")
    commands.add_parser("imports").add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    locks = args.lock or [ROOT / "uv.lock"]
    try:
        if args.command == "requirements":
            lines = requirements(locks, args.pyproject, args.prefix)
        elif args.command == "seal":
            lines = seal(args.directory)
        elif args.command == "wheels":
            lines = wheels(args.directory, locks, args.prefix)
        elif args.command == "imports":
            lines = imports(args.directory, args.prefix)
        elif args.command == "expected":
            lines = expected_distributions(locks, args.prefix)
        else:
            lines = verify(args.directory, locks, args.prefix)
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
