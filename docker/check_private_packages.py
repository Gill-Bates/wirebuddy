#!/usr/bin/env python3
#
# docker/check_private_packages.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Allowlist for the private gillbates-* packages: compiled modules, re-export stubs, data and licenses only.

``wheels DIR`` checks built wheels (CI wheels job); ``tree SITE_PACKAGES`` checks the installed result
(CI, run inside the finished image). Any file outside the allowlist fails the check, and every package
must ship the license files its METADATA declares. ``--require-stripped`` also rejects ``.so`` files
that still carry a symbol table or debug sections.
"""

from __future__ import annotations

import ast
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

PACKAGE_FILES = (
    re.compile(r"__init__\.py"),
    re.compile(r"py\.typed"),
    re.compile(r"[A-Za-z0-9_]+\.cpython-\d+[a-z]*-[a-z0-9_]+-linux-gnu\.so"),
)
# Bundled data, per package: not code.
PACKAGE_DATA = {
    "gillbates_country_flags": (re.compile(r"flags/LICENSE"), re.compile(r"flags/4x3/[a-z0-9-]+\.svg")),
    # RCT object catalogue: JSON read at runtime through importlib.resources, no code.
    "gillbates_rct_protocol": (re.compile(r"catalog/objects\.json"),),
}
DIST_INFO_FILES = (
    re.compile(r"METADATA|WHEEL|RECORD|top_level\.txt"),
    re.compile(r"licenses/.+"),
)
# Written by pip on install only.
INSTALLED_DIST_INFO_FILES = (re.compile(r"INSTALLER|REQUESTED|direct_url\.json"),)
# direct_url.json must point at the local wheel, never at the private git repository.
LOCAL_WHEEL_URL_PREFIX = "file:///tmp/libs-wheels/"
# Nested subpackage directories are plain identifiers; "..", "." and empty parts never match.
SUBPACKAGE_DIR = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PACKAGE_DIR = re.compile(r"gillbates_[a-z0-9_]+")
DIST_INFO_DIR = re.compile(r"(gillbates_[a-z0-9_]+)-[^/]+\.dist-info")
# Third-party license of the bundled flags: kept byte for byte next to the data and in the dist-info.
THIRD_PARTY_LICENSES = {"gillbates_country_flags": "flags/LICENSE"}


def init_problems(source: str) -> list[str]:
    """Return what in an ``__init__.py`` is more than a docstring, relative re-exports and ``__all__``."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [f"__init__.py does not parse: {exc}"]
    problems = []
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if isinstance(node, ast.ImportFrom) and node.level >= 1 and node.module:
            continue
        if (
            isinstance(node, ast.Assign)
            and [getattr(t, "id", None) for t in node.targets] == ["__all__"]
            and isinstance(node.value, ast.List | ast.Tuple)
            and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.value.elts)
        ):
            continue
        problems.append(f"__init__.py line {node.lineno}: {type(node).__name__} is not a re-export")
    return problems


def file_problem(name: str, *, installed: bool) -> str | None:
    """Return why a path (``<top>/<rest>``) is outside the allowlist, or None."""
    top, _, rest = name.partition("/")
    if not rest:
        return f"{name}: stray top-level file"
    if PACKAGE_DIR.fullmatch(top):
        *subdirs, base = rest.split("/")
        if any(pattern.fullmatch(rest) for pattern in PACKAGE_DATA.get(top, ())):
            return None
        ok = all(SUBPACKAGE_DIR.fullmatch(part) for part in subdirs) and any(p.fullmatch(base) for p in PACKAGE_FILES)
        return None if ok else f"{name}: not on the allowlist"
    if DIST_INFO_DIR.fullmatch(top):
        allowed = DIST_INFO_FILES + (INSTALLED_DIST_INFO_FILES if installed else ())
    else:
        return f"{name}: unexpected top-level entry {top!r}"
    return None if any(pattern.fullmatch(rest) for pattern in allowed) else f"{name}: not on the allowlist"


def unstripped_sections(data: bytes) -> list[str]:
    """Return the symbol table and debug sections of a little-endian ELF64 file (amd64 and arm64)."""
    if data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        return ["not a little-endian ELF64 file"]
    if len(data) < 0x40:
        return ["truncated ELF64 header"]
    shoff, shentsize, shnum, shstrndx = struct.unpack_from("<Q10xHHH", data, 0x28)
    # Section headers: sh_name at +0, sh_offset at +24, sh_size at +32.
    if shentsize < 40 or shoff + shnum * shentsize > len(data) or shstrndx >= shnum:
        return ["ELF64 section header table is out of bounds"]
    headers = [struct.unpack_from("<I20xQQ", data, shoff + i * shentsize) for i in range(shnum)]
    strtab_offset = headers[shstrndx][1]
    if strtab_offset > len(data):
        return ["ELF64 section name table is out of bounds"]
    names = [data[strtab_offset + n :].split(b"\0", 1)[0].decode("ascii", "replace") for n, _, _ in headers]
    return [n for n in names if n == ".symtab" or n.startswith(".debug")]


def read_checks(name: str, data: bytes, *, require_stripped: bool = False) -> list[str]:
    """Content checks for the files whose content, not just name, matters."""
    top, _, rest = name.partition("/")
    if require_stripped and PACKAGE_DIR.fullmatch(top) and rest.endswith(".so"):
        return [f"{name}: not stripped ({section})" for section in unstripped_sections(data)]
    if PACKAGE_DIR.fullmatch(top) and rest.rsplit("/", 1)[-1] == "__init__.py":
        return [f"{name}: {problem}" for problem in init_problems(data.decode("utf-8", "replace"))]
    if DIST_INFO_DIR.fullmatch(top) and rest == "direct_url.json":
        try:
            url = json.loads(data.decode("utf-8")).get("url")
        except ValueError, AttributeError:
            url = None
        if not (isinstance(url, str) and url.startswith(LOCAL_WHEEL_URL_PREFIX)):
            return [f"{name}: does not point at {LOCAL_WHEEL_URL_PREFIX}"]
    return []


def license_problems(files: dict[str, bytes]) -> list[str]:
    """Each package ships the license files its METADATA declares; the bundled third-party license stays unchanged."""
    problems = []
    dist_infos = {m.group(1): m.group(0) for name in files if (m := DIST_INFO_DIR.fullmatch(name.split("/", 1)[0]))}
    packages = {name.split("/", 1)[0] for name in files if PACKAGE_DIR.fullmatch(name.split("/", 1)[0])}
    for package in sorted(packages):
        dist_info = dist_infos.get(package)
        if dist_info is None:
            problems.append(f"{package}: no dist-info next to the package")
            continue
        metadata = files.get(f"{dist_info}/METADATA", b"").decode("utf-8", "replace")
        if not re.search(r"^License(-Expression)?: \S", metadata, re.MULTILINE):
            problems.append(f"{dist_info}: METADATA declares no license")
        declared = re.findall(r"^License-File: (\S.*)$", metadata, re.MULTILINE)
        if not declared:
            problems.append(f"{dist_info}: METADATA declares no License-File")
        problems += [
            f"{dist_info}: licenses/{item} is declared but missing"
            for item in declared
            if f"{dist_info}/licenses/{item}" not in files
        ]
        third_party = THIRD_PARTY_LICENSES.get(package)
        if third_party:
            bundled = files.get(f"{package}/{third_party}")
            copies = [
                data
                for name, data in files.items()
                if name.startswith(f"{dist_info}/licenses/") and name.endswith(third_party)
            ]
            if bundled is None or not copies or any(copy != bundled for copy in copies):
                problems.append(f"{package}: {third_party} is missing or differs from the dist-info copy")
    return problems


def analyse(files: dict[str, bytes], *, installed: bool, require_stripped: bool) -> tuple[list[str], int]:
    """Run every check over ``name -> content``; return the problems and the number of packages."""
    problems = []
    for name, data in sorted(files.items()):
        found = file_problem(name, installed=installed)
        if found:
            problems.append(found)
        else:
            problems += read_checks(name, data, require_stripped=require_stripped)
    problems += license_problems(files)
    return problems, len({name.split("/", 1)[0] for name in files if PACKAGE_DIR.fullmatch(name.split("/", 1)[0])})


def check_wheels(directory: Path, *, require_stripped: bool = False) -> tuple[list[str], int]:
    problems: list[str] = []
    wheels = sorted(directory.glob("gillbates_*.whl"))
    for wheel in wheels:
        with zipfile.ZipFile(wheel) as archive:
            files = {i.filename: archive.read(i) for i in archive.infolist() if not i.is_dir()}
        found, _ = analyse(files, installed=False, require_stripped=require_stripped)
        problems += [f"{wheel.name}: {problem}" for problem in found]
    return problems, len(wheels)


def check_tree(site_packages: Path, *, require_stripped: bool = False) -> tuple[list[str], int]:
    problems: list[str] = []
    files: dict[str, bytes] = {}
    for entry in sorted(p for p in site_packages.iterdir() if p.name.startswith("gillbates_")):
        if not entry.is_dir() or entry.is_symlink():
            problems.append(f"{entry.name}: stray file or link next to the packages")
            continue
        for path in sorted(entry.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                continue
            name = path.relative_to(site_packages).as_posix()
            if path.is_file() and not path.is_symlink():
                files[name] = path.read_bytes()
            else:
                problems.append(f"{name}: not a regular file")
    found, count = analyse(files, installed=True, require_stripped=require_stripped)
    return problems + found, count


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a != "--require-stripped"]
    require_stripped = len(args) != len(argv) - 1
    if len(args) != 2 or args[0] not in {"wheels", "tree"}:
        print("usage: check_private_packages.py [--require-stripped] wheels DIR | tree SITE_PACKAGES", file=sys.stderr)
        return 2
    check = check_wheels if args[0] == "wheels" else check_tree
    problems, count = check(Path(args[1]), require_stripped=require_stripped)
    if count == 0:
        problems.append(f"no gillbates package found in {args[1]} - nothing was checked")
    for problem in problems:
        print(f"✗ {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"✓ {count} private package(s) hold only compiled modules, re-export stubs, data and their licenses")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
