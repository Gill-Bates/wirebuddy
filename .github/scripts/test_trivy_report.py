#!/usr/bin/env python3
#
# .github/scripts/test_trivy_report.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import trivy_report


class FindingVerdictTest(unittest.TestCase):
	def _vuln(self, ident="CVE-1", severity="HIGH", fixed="2.0"):
		vuln = {"VulnerabilityID": ident, "PkgName": "libc", "InstalledVersion": "1.0", "Severity": severity}
		if fixed:
			vuln["FixedVersion"] = fixed
		return vuln

	def _report(self, *vulns, **result):
		return {"SchemaVersion": 2, "Results": [{"Target": "debian", "Vulnerabilities": list(vulns), **result}]}

	def test_secret_finding_blocks_without_claiming_a_fix(self):
		secret = {"Severity": "HIGH", "RuleID": "secret-rule"}
		report = {"SchemaVersion": 2, "Results": [{"Target": "config.env", "Secrets": [secret]}]}

		found = trivy_report.collect_findings(report)
		verdict = trivy_report.verdict_line(found, False)

		self.assertEqual(len(found.blocking), 1)
		self.assertEqual(verdict, "⚠️ 0 CRITICAL, 1 HIGH (ignored: 0)")

	def test_fixable_high_blocks_and_unfixed_is_only_counted(self):
		found = trivy_report.collect_findings(self._report(self._vuln(), self._vuln("CVE-2", "CRITICAL", fixed=""), self._vuln("CVE-3", "LOW")))

		self.assertEqual([row[1] for row in found.blocking], ["CVE-1"])
		self.assertEqual(found.unfixed, {"CRITICAL": 1, "HIGH": 0})

		unfixed_only = trivy_report.collect_findings(self._report(self._vuln(fixed="")))
		self.assertEqual(unfixed_only.blocking, [])

	def test_ignored_finding_is_counted_and_does_not_block(self):
		found = trivy_report.collect_findings(self._report(self._vuln()), frozenset({"CVE-1"}))

		self.assertEqual((found.blocking, found.ignored), ([], 1))

	def test_incomplete_finding_entry_fails_the_scan(self):
		for entry in (
			{"VulnerabilityID": "CVE-1", "Severity": "HIGH"},
			{"Severity": "HIGH", "PkgName": "libc"},
			{"VulnerabilityID": "CVE-1", "PkgName": "libc", "Severity": "SEVERE"},
		):
			with self.assertRaises(trivy_report.ScanError, msg=entry):
				trivy_report.collect_findings(self._report(entry))


class IgnoreFileTest(unittest.TestCase):
	def setUp(self):
		self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-report-test-")
		self.addCleanup(self.temp_dir.cleanup)
		self.path = Path(self.temp_dir.name) / ".trivyignore"

	def _load(self, text, now=date(2026, 6, 1)):
		self.path.write_text(text, encoding="utf-8")
		with mock.patch.object(trivy_report, "today", return_value=now), contextlib.redirect_stderr(io.StringIO()):
			return trivy_report.load_ignores(self.path)

	def test_unexpired_entries_apply_and_expired_ones_do_not(self):
		text = "# reason\nCVE-1 exp:2026-06-02\nCVE-2 exp:2026-06-01\nCVE-3 exp:2026-05-01\n\n"
		self.assertEqual(self._load(text), frozenset({"CVE-1"}))

	def test_malformed_entries_fail(self):
		for text in ("CVE-1\n", "CVE-1 exp:2026-13-01\n", "CVE-1 exp:2026-6-1\n", "CVE-1 exp:2026-06-01 extra\n", "CVE-1 # reason\n"):
			with self.assertRaises(trivy_report.ScanError, msg=text):
				self._load(text)

	def test_unreadable_file_fails(self):
		with self.assertRaises(trivy_report.ScanError):
			trivy_report.load_ignores(self.path.with_name("missing"))


HIGH_VULN = {"VulnerabilityID": "CVE-1", "PkgName": "libc", "Severity": "HIGH", "FixedVersion": "2"}


class ImageVerdictTest(unittest.TestCase):
	def setUp(self):
		self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-report-test-")
		self.addCleanup(self.temp_dir.cleanup)
		self.root = Path(self.temp_dir.name)

	def _run(self, vulns, ignore_text=None, fail=True):
		results = [{"Target": "debian", "Class": "os-pkgs", "Packages": [{"Name": "libc"}], "Vulnerabilities": vulns}]
		report = self.root / "report.json"
		report.write_text(json.dumps({"SchemaVersion": 2, "Results": results}), encoding="utf-8")
		argv = ["status", str(report), "--expect-class", "os-pkgs"]
		if ignore_text is not None:
			ignorefile = self.root / ".trivyignore"
			ignorefile.write_text(ignore_text, encoding="utf-8")
			argv += ["--ignorefile", str(ignorefile)]
		if fail:
			argv.append("--fail-on-findings")
		with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
			try:
				return trivy_report.run_status(trivy_report.build_parser().parse_args(argv))
			except trivy_report.ScanError:
				return 2

	def test_exit_codes_follow_the_verdict(self):
		unfixed = {**HIGH_VULN, "FixedVersion": ""}
		self.assertEqual(self._run([HIGH_VULN]), 1)
		self.assertEqual(self._run([HIGH_VULN], fail=False), 0)
		self.assertEqual(self._run([unfixed]), 0)
		self.assertEqual(self._run([HIGH_VULN], "CVE-1 exp:2999-01-01\n"), 0)
		self.assertEqual(self._run([HIGH_VULN], "CVE-1 exp:2000-01-01\n"), 1)
		self.assertEqual(self._run([HIGH_VULN], "CVE-1\n"), 2)


class SecretScanEvidenceTest(unittest.TestCase):
	def setUp(self):
		self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-report-test-")
		self.addCleanup(self.temp_dir.cleanup)
		self.root = Path(self.temp_dir.name)
		self.scan_input = self.root / "source"
		self.scan_input.mkdir()
		(self.scan_input / "app.py").write_text("print('safe')\n", encoding="utf-8")
		self.report = self.root / "report.json"
		self.report.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
		self.log_file = self.root / "trivy.log"

	def _args(self):
		return trivy_report.build_parser().parse_args(
			[
				"status",
				str(self.report),
				"--expect-class",
				"secret",
				"--input",
				str(self.scan_input),
				"--log-file",
				str(self.log_file),
				"--summary-title",
				"Trivy source scan",
			]
		)

	def test_clean_secret_report_describes_input_evidence_without_claiming_file_count(self):
		self.log_file.write_text(f"INFO {trivy_report.SCANNER_ENABLED_LOG_LINE}\n", encoding="utf-8")
		output = io.StringIO()
		log_output = io.StringIO()

		with contextlib.redirect_stdout(output), contextlib.redirect_stderr(log_output):
			status = trivy_report.run_status(self._args())

		self.assertEqual(status, 0)
		self.assertIn(trivy_report.SCAN_EVIDENCE_NOTE, output.getvalue())
		self.assertIn(f"secret input: {self.scan_input} is present and non-empty", log_output.getvalue())

	def test_clean_secret_report_requires_nonempty_input(self):
		self.log_file.write_text(f"INFO {trivy_report.SCANNER_ENABLED_LOG_LINE}\n", encoding="utf-8")
		empty_input = self.root / "empty"
		empty_input.mkdir()
		args = self._args()
		args.input = empty_input

		with self.assertRaisesRegex(trivy_report.ScanError, "secret scan input missing or empty"):
			trivy_report.run_status(args)

	def test_unsupported_report_schema_is_rejected(self):
		self.report.write_text(json.dumps({"SchemaVersion": 3, "Results": []}), encoding="utf-8")

		with self.assertRaisesRegex(trivy_report.ScanError, "unsupported Trivy report SchemaVersion 3"):
			trivy_report.run_status(self._args())

	def test_secret_report_requires_enabled_scanner_log_line(self):
		self.log_file.write_text("INFO scan completed\n", encoding="utf-8")

		with self.assertRaisesRegex(trivy_report.ScanError, "lacks 'Secret scanning is enabled'"):
			trivy_report.run_status(self._args())


class ArtifactReferenceTest(unittest.TestCase):
	DIGEST = "sha256:" + "a" * 64

	def setUp(self):
		self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-report-test-")
		self.addCleanup(self.temp_dir.cleanup)
		self.report = Path(self.temp_dir.name) / "report.json"

	def _run(self, report, ref):
		self.report.write_text(json.dumps(report), encoding="utf-8")
		args = trivy_report.build_parser().parse_args(["status", str(self.report), "--expect-class", "os-pkgs", "--expect-ref", ref])
		with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
			return trivy_report.run_status(args)

	def _report(self, **fields):
		results = [{"Target": "debian", "Class": "os-pkgs", "Packages": [{"Name": "libc6"}]}]
		return {"SchemaVersion": 2, "Results": results, **fields}

	def test_matching_artifact_name_passes(self):
		self.assertEqual(self._run(self._report(ArtifactName="wirebuddy:test-amd64"), "wirebuddy:test-amd64"), 0)

	def test_match_only_through_repo_digests_passes(self):
		report = self._report(ArtifactName="other", Metadata={"RepoDigests": [f"owner/wirebuddy@{self.DIGEST}"]})
		self.assertEqual(self._run(report, self.DIGEST), 0)

	def test_digest_must_match_the_full_reference_component(self):
		report = self._report(ArtifactName="other", Metadata={"RepoDigests": [f"owner/wirebuddy@{self.DIGEST}a"]})
		with self.assertRaisesRegex(trivy_report.ScanError, "expected"):
			self._run(report, self.DIGEST)

	def test_report_of_another_artifact_fails(self):
		report = self._report(ArtifactName="wirebuddy:test-arm64", Metadata={"RepoTags": ["wirebuddy:test-arm64"]})
		with self.assertRaisesRegex(trivy_report.ScanError, "expected 'wirebuddy:test-amd64'"):
			self._run(report, "wirebuddy:test-amd64")

	def test_tag_that_only_has_the_expected_tag_as_a_prefix_fails(self):
		report = self._report(ArtifactName="wirebuddy:test-amd64-old", Metadata={"RepoTags": ["wirebuddy:test-amd64-old"]})
		with self.assertRaisesRegex(trivy_report.ScanError, "expected 'wirebuddy:test-amd64'"):
			self._run(report, "wirebuddy:test-amd64")

	def test_foreign_artifact_without_metadata_fails(self):
		with self.assertRaisesRegex(trivy_report.ScanError, "report describes 'other:1'"):
			self._run(self._report(ArtifactName="other:1"), self.DIGEST)

	def test_empty_reference_fails(self):
		with self.assertRaisesRegex(trivy_report.ScanError, "reference is empty"):
			self._run(self._report(ArtifactName="wirebuddy:test-amd64"), "")


if __name__ == "__main__":
	unittest.main()
