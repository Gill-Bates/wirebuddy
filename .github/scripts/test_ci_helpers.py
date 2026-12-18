#!/usr/bin/env python3
#
# .github/scripts/test_ci_helpers.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import contextlib
import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ci_job_setup
import ci_output
import dependency_gate
import install_trivy
import update_tool_checksums


class CiOutputTest(unittest.TestCase):
	def test_writes_single_line_outputs_to_stdout_and_github_file(self):
		with tempfile.TemporaryDirectory(prefix="ci-output-test-") as directory:
			output_file = Path(directory) / "github-output"
			stdout = io.StringIO()
			with patch.dict("os.environ", {"GITHUB_OUTPUT": str(output_file)}), contextlib.redirect_stdout(stdout):
				ci_output.write_outputs({"result": "passed"})

			self.assertEqual(stdout.getvalue(), "result=passed\n")
			self.assertEqual(output_file.read_text(encoding="utf-8"), "result=passed\n")

	def test_rejects_newline_before_writing_workflow_output(self):
		with tempfile.TemporaryDirectory(prefix="ci-output-test-") as directory:
			output_file = Path(directory) / "github-output"
			with (
				patch.dict("os.environ", {"GITHUB_OUTPUT": str(output_file)}),
				self.assertRaisesRegex(ValueError, "not a single line"),
			):
				ci_output.write_outputs({"result": "first\nsecond"})

			self.assertFalse(output_file.exists())

	def test_workflow_command_text_is_neutralized(self):
		self.assertEqual(
			ci_output.format_line("error", "::add-mask::secret", github=True),
			"::error::: :add-mask::secret",
		)


class JobTempSetupTest(unittest.TestCase):
	def test_writes_temp_variables_only_for_an_existing_runner_directory(self):
		with tempfile.TemporaryDirectory(prefix="ci-job-test-") as directory:
			root = Path(directory)
			runner_temp = root / "runner-temp"
			runner_temp.mkdir()
			env_file = root / "github-env"
			with patch.dict("os.environ", {"GITHUB_ENV": str(env_file), "RUNNER_TEMP": str(runner_temp)}):
				self.assertEqual(ci_job_setup.point_temp_at_runner_temp(), 0)

			self.assertEqual(
				env_file.read_text(encoding="utf-8"),
				f"TMPDIR={runner_temp}\nTMP={runner_temp}\nTEMP={runner_temp}\n",
			)

	def test_rejects_missing_runner_directory_without_writing_environment(self):
		with tempfile.TemporaryDirectory(prefix="ci-job-test-") as directory:
			root = Path(directory)
			env_file = root / "github-env"
			missing = root / "missing"
			output = io.StringIO()
			with (
				patch.dict("os.environ", {"GITHUB_ENV": str(env_file), "RUNNER_TEMP": str(missing)}),
				contextlib.redirect_stdout(output),
			):
				self.assertEqual(ci_job_setup.point_temp_at_runner_temp(), 1)

			self.assertIn("RUNNER_TEMP is empty, multi-line or not a directory", output.getvalue())
			self.assertFalse(env_file.exists())


class DependencyGateTest(unittest.TestCase):
	def test_only_success_passes(self):
		self.assertEqual(dependency_gate.rejected({"a": {"result": "success"}}), [])
		for result in ("failure", "cancelled", "skipped"):
			self.assertEqual(dependency_gate.rejected({"a": {"result": "success"}, "b": {"result": result}}), [f"b: {result}"])

	def test_missing_or_malformed_needs_reject(self):
		for needs in (None, {}, [], {"a": "success"}, {"a": {}}):
			self.assertTrue(dependency_gate.rejected(needs), needs)


class ToolChecksumTest(unittest.TestCase):
	WORKFLOW = (
		'          ACTIONLINT_VERSION: "1.7.13"\n'
		"          ACTIONLINT_SHA256: " + "0" * 64 + "\n"
		'          TRIVY_VERSION: "0.70.1"\n'
		"          TRIVY_SHA256: " + "1" * 64 + "\n"
	)
	ACTIONLINT = update_tool_checksums.TOOLS[0]

	def test_version_and_checksum_become_a_pair(self):
		checksums = f"{'a' * 64}  actionlint_1.7.13_linux_amd64.tar.gz\n{'b' * 64}  actionlint_1.7.13_darwin_arm64.tar.gz\n"
		updated = update_tool_checksums.update_text(self.WORKFLOW, self.ACTIONLINT, checksums)
		self.assertIn(f"ACTIONLINT_SHA256: {'a' * 64}\n", updated)
		self.assertIn(f"TRIVY_SHA256: {'1' * 64}\n", updated)

	def test_unknown_formats_are_held_with_the_exact_error(self):
		cases = {
			"has 0 entries for actionlint_1.7.13_linux_amd64.tar.gz": f"{'a' * 64}  other.tar.gz\n",
			"is not a sha256 digest": "zz  actionlint_1.7.13_linux_amd64.tar.gz\n",
			"has 2 entries": f"{'a' * 64}  actionlint_1.7.13_linux_amd64.tar.gz\n" * 2,
		}
		for message, checksums in cases.items():
			with self.assertRaisesRegex(update_tool_checksums.HeldError, message):
				update_tool_checksums.update_text(self.WORKFLOW, self.ACTIONLINT, checksums)

	def test_non_https_urls_are_refused(self):
		with self.assertRaises(update_tool_checksums.HeldError):
			update_tool_checksums.fetch("http://example.invalid/checksums.txt")

	def test_checked_in_workflow_pins_resolve(self):
		text = update_tool_checksums.DEFAULT_WORKFLOW.read_text(encoding="utf-8")
		for tool in update_tool_checksums.TOOLS:
			update_tool_checksums.pinned_value(text, tool.version_variable)
			update_tool_checksums.pinned_value(text, tool.checksum_variable)


if __name__ == "__main__":
	unittest.main()


class InstallTrivyTest(unittest.TestCase):
	def _archive(self, directory: Path, member: str) -> Path:
		payload = directory / "payload"
		payload.write_bytes(b"binary")
		archive = directory / "trivy.tar.gz"
		with tarfile.open(archive, "w:gz") as tar:
			tar.add(payload, arcname=member)
		return archive

	def test_matching_checksum_installs_only_the_binary(self):
		with tempfile.TemporaryDirectory(prefix="install-trivy-test-") as directory:
			root = Path(directory)
			archive = self._archive(root, "trivy")
			digest = hashlib.sha256(archive.read_bytes()).hexdigest()
			binary = install_trivy.install(archive, digest, root / "bin")
			self.assertEqual(binary.read_bytes(), b"binary")

	def test_wrong_checksum_and_missing_binary_are_refused(self):
		with tempfile.TemporaryDirectory(prefix="install-trivy-test-") as directory:
			root = Path(directory)
			archive = self._archive(root, "other")
			with self.assertRaisesRegex(install_trivy.InstallError, "checksum mismatch"):
				install_trivy.install(archive, "0" * 64, root / "bin")
			with self.assertRaisesRegex(install_trivy.InstallError, "no trivy binary"):
				install_trivy.install(archive, hashlib.sha256(archive.read_bytes()).hexdigest(), root / "bin")
			self.assertFalse((root / "bin" / "trivy").exists())
