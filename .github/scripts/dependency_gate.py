#!/usr/bin/env python3
#
# .github/scripts/dependency_gate.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Reduce the `needs` context of the CI aggregate job to one verdict.

Every job passed in is required and runs unconditionally, so anything but `success`
(failed, cancelled, skipped) rejects the change.
"""

import json
import os
import sys
from pathlib import Path

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"


def rejected(needs: object) -> list[str]:
	"""Return `job: result` for every required job that is not `success`; malformed input rejects."""
	if not isinstance(needs, dict) or not needs:
		return ["needs: missing or malformed"]
	failures = []
	for job, entry in sorted(needs.items()):
		result = entry.get("result") if isinstance(entry, dict) else None
		if result != "success":
			failures.append(f"{job}: {result}")
	return failures


def main() -> int:
	print_header(SCRIPT, "Verdict over the required CI jobs", __author__, HELP_URL)
	try:
		needs = json.loads(os.environ.get("NEEDS_JSON", ""))
	except json.JSONDecodeError:
		needs = None
	failures = rejected(needs)
	for failure in failures:
		log("error", f"required job not successful: {failure}")
	if failures:
		return 1
	log("info", f"all {len(needs)} required jobs succeeded")
	return 0


if __name__ == "__main__":
	sys.exit(main())
