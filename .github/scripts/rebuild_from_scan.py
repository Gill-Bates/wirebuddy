#!/usr/bin/env python3
#
# .github/scripts/rebuild_from_scan.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Dispatch one replacement build for validated fixable image findings."""

import hashlib
import json
import os
from pathlib import Path

from failure_issue import gh
from release_tags import inspect_manifest
from trivy_report import load_report, prove_coverage, prove_ref, results_of


def remediation_key(matrix: dict, directory: Path) -> str | None:
	entries = matrix.get("include", [])
	if {entry["arch"] for entry in entries} != {"amd64", "arm64"} or len(entries) != 2:
		raise ValueError("Both platform reports are required")
	findings = []
	for entry in entries:
		report = load_report(directory / f"trivy-{entry['arch']}.json")
		prove_coverage(report, ["os-pkgs", "lang-pkgs"], None)
		prove_ref(report, entry["digest"])
		for result in results_of(report):
			findings.extend(
				(entry["digest"], finding["VulnerabilityID"], finding["PkgName"], finding["FixedVersion"])
				for finding in result.get("Vulnerabilities") or []
				if finding.get("Severity") in ("HIGH", "CRITICAL") and finding.get("FixedVersion")
			)
	if not findings:
		return None
	return hashlib.sha256(json.dumps(sorted(findings)).encode()).hexdigest()


def main() -> None:
	matrix = json.loads(os.environ["SCAN_MATRIX"])
	key = remediation_key(matrix, Path("reports"))
	if key is None:
		print("No fixable HIGH/CRITICAL findings; no replacement build needed")
		return
	current, _ = inspect_manifest(f"{os.environ['IMAGE_NAME']}:latest")
	if current != os.environ["SCANNED_INDEX"]:
		print("Published image changed since scanning; no stale rebuild dispatched")
		return
	repository = os.environ["GITHUB_REPOSITORY"]
	pages = json.loads(gh("api", f"repos/{repository}/actions/workflows/docker-build.yml/runs?per_page=100", "--paginate", "--slurp"))
	prefixes = (f"docker-build-{key}-", f"03-docker-build-{key}-")
	if any(run.get("display_title", "").startswith(prefixes) for page in pages for run in page["workflow_runs"]):
		print("Replacement for these image findings was already requested")
		return
	gh("workflow", "run", "docker-build.yml", "--repo", repository, "--ref", "main", "-f", "rebuild=true", "-f", f"rebuild_subject={key}")
	print(f"Requested replacement build for remediation {key}")


if __name__ == "__main__":
	main()
