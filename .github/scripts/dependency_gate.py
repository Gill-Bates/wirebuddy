#!/usr/bin/env python3
#
# .github/scripts/dependency_gate.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Reduce the `needs` context of the CI aggregate job to one verdict."""

import json
import os
import sys

REQUIRED_JOBS = frozenset({"manifest", "workflows", "zizmor", "container", "stylelint", "check", "source-scan", "changes"})


def rejected(needs: object, ui: str) -> list[str]:
	if not isinstance(needs, dict) or not needs:
		return ["needs: missing or malformed"]
	failures = []
	for job in sorted(REQUIRED_JOBS):
		entry = needs.get(job)
		result = entry.get("result") if isinstance(entry, dict) else None
		if result != "success":
			failures.append(f"{job}: {result}")

	layout = needs.get("layout")
	result = layout.get("result") if isinstance(layout, dict) else None
	if ui == "true" and result != "success":
		failures.append(f"layout (UI change): {result}")
	elif ui == "false" and result != "skipped":
		failures.append(f"layout (no UI change): {result}, expected skipped")
	elif ui not in ("true", "false"):
		failures.append(f"changes.ui: invalid value {ui!r}")
	return failures


def main() -> int:
	try:
		needs = json.loads(os.environ.get("NEEDS_JSON", ""))
	except json.JSONDecodeError:
		needs = None
	failures = rejected(needs, os.environ.get("UI_RELEVANT", ""))
	for failure in failures:
		print(f"::error::required job not successful: {failure}", file=sys.stderr)
	if failures:
		return 1
	print(f"All {len(REQUIRED_JOBS) + 1} required CI jobs passed")
	return 0


if __name__ == "__main__":
	sys.exit(main())
