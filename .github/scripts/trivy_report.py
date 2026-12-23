#!/usr/bin/env python3
#
# .github/scripts/trivy_report.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Validate a Trivy JSON report, state its available scan evidence and print a verdict.

The report is the complete scan output. Blocking is derived here: a fixable CRITICAL or HIGH
vulnerability without an unexpired --ignorefile entry, or any CRITICAL/HIGH secret or misconfiguration.

Exit 0: valid report with required scan evidence (findings are counted, not failed on).
Exit 1: blocking findings present and --fail-on-findings was given.
Exit 2: scanner evidence is invalid, such as a missing report or scan input, an unreadable or
malformed ignore file, or a report of another artifact than --expect-ref names.
"""

import argparse
import json
import re
import sys
from collections.abc import Collection
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"

CLASSES = ("os-pkgs", "lang-pkgs", "secret")
# Report schema this gate was written against; an unknown one is refused, not guessed at.
SUPPORTED_SCHEMA_VERSIONS = (2,)
SCOPE_LINE = "_Scope: complete report; fixable HIGH/CRITICAL without an unexpired `.trivyignore` entry block, unfixed ones are counted only._"
SOURCE_SCOPE_LINE = "_Scope: complete report; HIGH/CRITICAL secrets and misconfigurations without an unexpired `.trivyignore` entry block._"
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
VULN_CLASSES = ("os-pkgs", "lang-pkgs")
IGNORE_LINE_RE = re.compile(r"^(\S+)\s+exp:(\d{4}-\d{2}-\d{2})$")
# Trivy log lines that mean the scan gated on nothing or on stale rules.
FORBIDDEN_LOG_LINES = ("No enabled scanners found", "Falling back to embedded checks")
# Logged by Trivy (pkg/commands/artifact/run.go, v0.70.0) only when the secret scanner is on.
SCANNER_ENABLED_LOG_LINE = "Secret scanning is enabled"
SCAN_EVIDENCE_NOTE = (
	"Secret-scan evidence is limited to the enabled-scanner log and a non-empty input; Trivy's clean JSON report does not include a scanned-file count."
)
FAILED_PREFIX = "❌ Scan evaluation failed: "


class ScanError(Exception):
	"""The report or available scan evidence is missing or invalid."""


def load_report(path: Path) -> dict[str, Any]:
	"""Read the report and check it is a Trivy report with a supported SchemaVersion."""
	try:
		data = json.loads(path.read_text(encoding="utf-8"))
	except (OSError, ValueError) as exc:
		raise ScanError(f"report missing or unreadable ({exc.__class__.__name__})") from exc
	version = data.get("SchemaVersion") if isinstance(data, dict) else None
	if not isinstance(version, int) or isinstance(version, bool):
		raise ScanError("not a Trivy report (SchemaVersion is not an integer)")
	if version not in SUPPORTED_SCHEMA_VERSIONS:
		raise ScanError(f"unsupported Trivy report SchemaVersion {version}")
	results = data.get("Results")
	if results is not None and not (isinstance(results, list) and all(isinstance(r, dict) for r in results)):
		raise ScanError("Results is not a list of objects")
	return data


def results_of(report: dict[str, Any]) -> list[dict[str, Any]]:
	return report.get("Results") or []


def input_is_present(path: Path) -> bool:
	"""A scan input counts as present when it is a non-empty file or directory."""
	if path.is_dir():
		return any(path.iterdir())
	return path.is_file() and path.stat().st_size > 0


def prove_coverage(report: dict[str, Any], classes: list[str], scan_input: Path | None) -> list[str]:
	"""Return one line per available coverage proof; raise on the first missing proof."""
	covered: list[str] = []
	for cls in dict.fromkeys(classes):
		if cls == "secret":
			# Clean secret reports have no Results, so the non-empty input is the report-side evidence.
			if scan_input is None or not input_is_present(scan_input):
				raise ScanError("secret scan input missing or empty")
			covered.append(f"secret input: {scan_input} is present and non-empty")
			continue
		proofs = [r for r in results_of(report) if r.get("Class") == cls and isinstance(r.get("Packages"), list) and r["Packages"]]
		if not proofs:
			raise ScanError(f"no {cls} result with Packages in the report (scan without list-all-pkgs?)")
		covered.extend(f"{cls}: {r.get('Target', 'unknown target')}, {len(r['Packages'])} packages" for r in proofs)
	return covered


def prove_targets(report: dict[str, Any], targets: list[str]) -> list[str]:
	"""Each named target must be a result that lists packages, so a clean file counts."""
	covered: list[str] = []
	for target in dict.fromkeys(targets):
		hits = [r for r in results_of(report) if r.get("Target") == target and isinstance(r.get("Packages"), list) and r["Packages"]]
		if not hits:
			raise ScanError(f"scan target {target} has no result with packages")
		covered.append(f"target: {target}, {len(hits[0]['Packages'])} packages")
	return covered


def prove_ref(report: dict[str, Any], ref: str) -> str:
	"""The report must describe the scanned artifact, so a valid report of another image fails."""
	if not ref.strip():
		raise ScanError("expected artifact reference is empty")
	metadata = report.get("Metadata") if isinstance(report.get("Metadata"), dict) else {}
	names = [
		report.get("ArtifactName"),
		*(metadata.get("RepoTags") or []),
		*(metadata.get("RepoDigests") or []),
	]
	for name in names:
		if not isinstance(name, str):
			continue
		if name == ref:
			return f"artifact: {name}"
		if re.fullmatch(r"sha256:[0-9a-f]{64}", ref) and name.rsplit("@", 1)[-1] == ref:
			return f"artifact: {name}"
	raise ScanError(f"report describes {report.get('ArtifactName')!r}, expected {ref!r}")


def check_scanner_log(path: Path, required: tuple[str, ...] = ()) -> None:
	"""Fail on a scan on nothing or on embedded rules, or on a missing required line."""
	try:
		lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
	except OSError as exc:
		raise ScanError(f"scanner log missing or unreadable ({exc.__class__.__name__})") from exc
	for marker in FORBIDDEN_LOG_LINES:
		if any(marker.lower() in line.lower() for line in lines):
			raise ScanError(f"scanner log contains '{marker}'")
	for marker in required:
		if not any(marker.lower() in line.lower() for line in lines):
			raise ScanError(f"scanner log lacks '{marker}'")


def _clean(value: Any) -> str:
	"""Make a report value safe for a markdown code block."""
	return re.sub(r"[`\r\n\t]+", " ", str(value))


def today() -> date:
	return datetime.now(UTC).date()


def load_ignores(path: Path) -> frozenset[str]:
	"""Return the IDs of unexpired entries of a plain .trivyignore; any other line fails.

	Every entry needs `exp:YYYY-MM-DD`; the entry stops applying on that date.
	"""
	try:
		lines = path.read_text(encoding="utf-8").splitlines()
	except (OSError, ValueError) as exc:
		raise ScanError(f"ignore file missing or unreadable ({exc.__class__.__name__})") from exc
	ids: set[str] = set()
	for number, raw in enumerate(lines, 1):
		line = raw.strip()
		if not line or line.startswith("#"):
			continue
		match = IGNORE_LINE_RE.match(line)
		if match is None:
			raise ScanError(f"{path.name}:{number} is not '<ID> exp:YYYY-MM-DD'")
		try:
			expires = date.fromisoformat(match[2])
		except ValueError as exc:
			raise ScanError(f"{path.name}:{number} has an invalid date") from exc
		if today() < expires:
			ids.add(match[1])
		else:
			log("warning", f"{path.name}:{number} {match[1]} expired on {expires}")
	return frozenset(ids)


class Findings:
	"""Rows are (severity, id, subject, detail); blocking ones decide the verdict."""

	def __init__(self) -> None:
		self.blocking: list[tuple[str, str, str, str]] = []
		self.unfixed = {"CRITICAL": 0, "HIGH": 0}
		self.ignored = 0

	def add_unless_ignored(self, severity: str, ident: str, target: str, ignores: Collection[str]) -> None:
		if severity not in ("CRITICAL", "HIGH"):
			return
		if ident in ignores:
			self.ignored += 1
		else:
			self.blocking.append((severity, ident, target, ""))

	def count(self, severity: str) -> int:
		return sum(1 for row in self.blocking if row[0] == severity)


def _entry(item: Any, id_key: str) -> dict[str, Any]:
	"""Return a finding entry that names an ID and a known severity, else fail the scan."""
	if not isinstance(item, dict) or item.get("Severity") not in SEVERITIES or not item.get(id_key):
		raise ScanError("report holds an incomplete finding entry")
	return item


def collect_findings(report: dict[str, Any], ignores: Collection[str] = frozenset()) -> Findings:
	"""Split the findings of a complete report into blocking, unfixed and ignored."""
	found = Findings()
	for r in results_of(report):
		target = r.get("Target", "")
		for item in r.get("Vulnerabilities") or []:
			v = _entry(item, "VulnerabilityID")
			if not v.get("PkgName"):
				raise ScanError("report holds an incomplete finding entry")
			severity = v["Severity"]
			if severity not in ("CRITICAL", "HIGH"):
				continue
			if not v.get("FixedVersion"):
				found.unfixed[severity] += 1
			elif v["VulnerabilityID"] in ignores:
				found.ignored += 1
			else:
				detail = f"{v.get('InstalledVersion', '')} -> {v['FixedVersion']}"
				found.blocking.append((severity, v["VulnerabilityID"], v["PkgName"], detail))
		for item in r.get("Misconfigurations") or []:
			m = _entry(item, "ID")
			if m.get("Status", "FAIL") == "FAIL":
				found.add_unless_ignored(m["Severity"], m["ID"], target, ignores)
		for item in r.get("Secrets") or []:
			sec = _entry(item, "RuleID")
			found.add_unless_ignored(sec["Severity"], sec["RuleID"], target, ignores)
	return found


def verdict_line(found: Findings, vuln_scan: bool) -> str:
	critical, high = found.count("CRITICAL"), found.count("HIGH")
	line = f"⚠️ {critical} CRITICAL, {high} HIGH with a fix available" if critical + high > 0 else "✅ No HIGH/CRITICAL findings with a fix available"
	if not vuln_scan:
		return f"{line.replace(' with a fix available', '')} (ignored: {found.ignored})"
	return f"{line} (unfixed, not blocking: {found.unfixed['CRITICAL']} CRITICAL, {found.unfixed['HIGH']} HIGH; ignored: {found.ignored})"


def render(title: str | None, verdict: str, rows: list[tuple[str, ...]], limit: int, scope: str = SCOPE_LINE) -> str:
	"""Build stdout: the bare verdict line, or the full summary block with a title."""
	if title is None:
		return verdict
	lines = [f"### {_clean(title)}", verdict]
	if verdict.startswith(FAILED_PREFIX):
		return "\n".join(lines)
	lines += ["", scope]
	if rows and limit > 0:
		lines.append("```")
		lines.extend("\t".join(_clean(c) for c in row) for row in rows[:limit])
		lines.append("```")
	return "\n".join(lines)


def run_status(args: argparse.Namespace) -> int:
	report = load_report(args.report)
	# A clean secret scan has no Results, so the log must show the scanner was enabled.
	required = (SCANNER_ENABLED_LOG_LINE,) if "secret" in args.expect_class else ()
	if required and args.log_file is None:
		raise ScanError("secret scan needs --log-file to prove the scanner ran")
	if args.log_file is not None:
		check_scanner_log(args.log_file, required)
	if args.expect_ref is not None:
		log("info", f"Scan evidence: {prove_ref(report, args.expect_ref)}")
	covered = prove_coverage(report, args.expect_class, args.input)
	for line in [*covered, *prove_targets(report, args.expect_target)]:
		log("info", f"Scan evidence: {line}")
	ignores = load_ignores(args.ignorefile) if args.ignorefile else frozenset()
	found = collect_findings(report, ignores)
	vuln_scan = any(cls in VULN_CLASSES for cls in args.expect_class)
	verdict = verdict_line(found, vuln_scan)
	summary = render(args.summary_title, verdict, found.blocking, args.list, SCOPE_LINE if vuln_scan else SOURCE_SCOPE_LINE)
	if "secret" in args.expect_class:
		summary = f"{summary}\n\n_{SCAN_EVIDENCE_NOTE}_"
	print(summary)
	if found.blocking and args.fail_on_findings:
		log("error", verdict)
		return 1
	return 0


def build_parser() -> argparse.ArgumentParser:
	parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
	sub = parser.add_subparsers(dest="command", required=True)
	status = sub.add_parser("status", help="Evaluate one report.")
	status.add_argument("report", type=Path, help="Trivy JSON report")
	status.add_argument(
		"--expect-class",
		action="append",
		choices=CLASSES,
		required=True,
		help="Result class the scan must cover; repeat for several",
	)
	status.add_argument(
		"--expect-target",
		action="append",
		default=[],
		help="Result target that must list packages; repeat for several",
	)
	status.add_argument(
		"--expect-ref",
		help="Image reference the report must describe (ArtifactName, RepoTags or RepoDigests)",
	)
	status.add_argument("--log-file", type=Path, help="Captured scanner log; required for class secret")
	status.add_argument("--input", type=Path, help="Scan input, required for 'secret'")
	status.add_argument("--ignorefile", type=Path, help="Plain .trivyignore applied to the verdict only")
	status.add_argument("--fail-on-findings", action="store_true", help="Exit 1 on blocking findings")
	status.add_argument("--summary-title", help="Print a markdown summary under this heading")
	status.add_argument("--list", type=int, default=0, help="List up to N findings")
	return parser


def main(argv: list[str] | None = None) -> int:
	sys.stdout.reconfigure(line_buffering=True, encoding="utf-8")  # type: ignore[attr-defined]
	print_header(SCRIPT, (__doc__ or "").strip().splitlines()[0], __author__, HELP_URL)
	args = build_parser().parse_args(argv)
	try:
		return run_status(args)
	except ScanError as exc:
		verdict = f"{FAILED_PREFIX}{exc}"
		log("error", verdict)
		print(render(args.summary_title, verdict, [], 0))
		return 2


if __name__ == "__main__":
	sys.exit(main())
