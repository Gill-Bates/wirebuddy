#!/usr/bin/env python3
#
# .github/scripts/check_version_preserved.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Fail when a maintenance change alters [project].version of pyproject.toml.

Maintenance builds keep the application version; only an intentional release changes it.
"""

import argparse
import sys
import tomllib
from pathlib import Path

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"
DEFAULT_PYPROJECT = SCRIPT.parent.parent.parent / "pyproject.toml"


def version_of(pyproject: str) -> str:
	return str(tomllib.loads(pyproject)["project"]["version"])


def main() -> int:
	print_header(SCRIPT, "Check that [project].version is unchanged against a base copy", __author__, HELP_URL)
	parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
	parser.add_argument("base", type=Path, help="pyproject.toml of the base revision")
	parser.add_argument("--pyproject", type=Path, default=DEFAULT_PYPROJECT)
	args = parser.parse_args()
	base, head = version_of(args.base.read_text(encoding="utf-8")), version_of(args.pyproject.read_text(encoding="utf-8"))
	if base != head:
		log("error", f"[project].version changed from {base} to {head}; maintenance must keep it")
		return 1
	log("info", f"[project].version unchanged: {head}")
	return 0


if __name__ == "__main__":
	sys.exit(main())
