#!/usr/bin/env python3
#
# .github/scripts/test_workflow_contracts.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Structural contracts of the workflows that no single run would notice drifting.

Text and regex parsing only, so the module runs on the stdlib like its siblings.
"""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import release_tags
import toolchain_parity

WORKFLOWS = Path(__file__).resolve().parent.parent / "workflows"
NAMES = ("ci", "docker-build", "docs-build")
JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):$")
WRITE_RE = re.compile(r"^\s+([a-z-]+): write\s*$")
USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")
PINNED_RE = re.compile(r"^\S+@[0-9a-f]{40} # v\S+$")
VERSION_GREP_RE = re.compile(r"""(?<!if )echo "\$VERSION" \| grep -qE '([^']+)'""")
RESERVED_GREP_RE = re.compile(r"""if echo "\$VERSION" \| grep -qE '([^']+)'; then""")
SCRIPTS = Path(__file__).resolve().parent
SCRIPT_REF_RE = re.compile(r"\.github/scripts/([A-Za-z0-9_.-]+)")
SPARSE_RE = re.compile(r"^\s+sparse-checkout: *(\|)?(.*)$")
SETUP_UV_VERSION_RE = re.compile(r"uses: astral-sh/setup-uv@\S+ # \S+\n\s+with:\n(?:\s+#.*\n)*\s+version: '([^']+)'")
SCOPED_HELPER_KEY = "credential.https://github.com/Gill-Bates/python-libraries.git.helper"
LAYOUT_MATRIX_RE = re.compile(r"^        browser: \$\{\{ fromJSON\(\((.+)\) && '(\[[^']+\])' \|\| '(\[[^']+\])'\) \}\}$", re.MULTILINE)
EVENT_COND_RE = re.compile(r"github\.event_name == '([\w-]+)'")
REF_COND_RE = re.compile(r"startsWith\(github\.ref, '([^']+)'\)")


def workflow(name: str) -> str:
	return (WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8")


def split_jobs(text: str) -> tuple[str, dict[str, str]]:
	"""Return the text before `jobs:` and every job's block, keyed by job id."""
	lines = text.splitlines()
	start = lines.index("jobs:")
	jobs: dict[str, list[str]] = {}
	current: list[str] | None = None
	for line in lines[start + 1 :]:
		match = JOB_RE.match(line)
		if match:
			current = jobs.setdefault(match.group(1), [])
		elif re.match(r"^  \S", line) or re.match(r"^\S", line):
			current = None
		if current is not None:
			current.append(line)
	return "\n".join(lines[:start]), {job: "\n".join(body) for job, body in jobs.items()}


def job_block(name: str, job_id: str) -> str:
	jobs = split_jobs(workflow(name))[1]
	if job_id not in jobs:
		raise AssertionError(f"{name}.yml has no job {job_id}")
	return jobs[job_id]


def layout_browsers(event_name: str, ref: str) -> tuple[str, ...]:
	"""Evaluate the layout job's `(a || b || ...) && 'full' || 'default'` browser expression for one event."""
	match = LAYOUT_MATRIX_RE.search(job_block("ci", "layout"))
	if match is None:
		raise AssertionError("layout browser matrix is not of the form (conditions) && 'full' || 'default'")
	conditions, full, default = match.groups()
	selected = False
	for condition in (part.strip() for part in conditions.split("||")):
		if event := EVENT_COND_RE.fullmatch(condition):
			selected |= event_name == event.group(1)
		elif prefix := REF_COND_RE.fullmatch(condition):
			selected |= ref.startswith(prefix.group(1))
		else:
			raise AssertionError(f"unsupported layout matrix condition: {condition}")
	return tuple(json.loads(full if selected else default))


class PlatformContractTest(unittest.TestCase):
	def test_build_matrix_equals_release_arches(self):
		match = re.search(r"BUILD_MATRIX: >-\n((?:[ \t]+.*\n)+?)[ \t]+run:", workflow("docker-build"))
		self.assertIsNotNone(match, "BUILD_MATRIX not found in docker-build.yml")
		matrix = {entry["platform"] for entry in json.loads(match.group(1))["include"]}
		self.assertEqual(matrix, {f"linux/{arch}" for arch in release_tags.ARCHES})


class ToolchainRecordingContractTest(unittest.TestCase):
	def record_librespeed(self, banner: str, exit_code: int = 0) -> subprocess.CompletedProcess[str]:
		block = job_block("docker-build", "build")
		step = block.split("- name: Record toolchain versions", 1)[1].split("- name: Upload toolchain versions", 1)[0]
		command = step.split('--entrypoint bash "${IMAGE_ID}" -c ', 1)[1].rsplit(" > ", 1)[0].strip()
		self.assertTrue(command.startswith("'") and command.endswith("'"))
		body = command[1:-1]
		lines = body.splitlines()
		start = next(index for index, line in enumerate(lines) if "librespeed-cli --version" in line)
		end = next(index for index in range(start + 1, len(lines)) if 'printf "sqlite3=' in lines[index])
		excerpt = "\n".join(lines[start:end])
		bash = shutil.which("bash")
		self.assertIsNotNone(bash, "bash is required to exercise the recorded workflow command")
		return subprocess.run(  # noqa: S603 - repository-owned shell excerpt; synthetic function output only
			[bash, "-c", 'set -euo pipefail; librespeed-cli() { printf "%s" "$BANNER"; return "$CLI_EXIT"; }; ' + excerpt],
			env={"BANNER": banner, "CLI_EXIT": str(exit_code)},
			capture_output=True,
			text=True,
			timeout=10,
			check=False,
		)

	def test_librespeed_license_banner_records_only_the_version(self):
		banner = (
			"librespeed-cli v1.0.15 (built on 2026-12-23)\n"
			"https://github.com/librespeed/speedtest-cli\n"
			"Licensed under GNU Lesser General Public License v3.0\n"
			"LibreSpeed\tCopyright (C) 2016-2020 Federico Dossena\n"
			"librespeed-cli\tCopyright (C) 2020 Maddie Zhan\n"
		)
		result = self.record_librespeed(banner)
		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(toolchain_parity.parse_record(result.stdout), {"librespeed_cli": "v1.0.15"})

	def test_librespeed_failed_command_does_not_record_a_successful_version(self):
		result = self.record_librespeed("librespeed-cli v1.0.15\n", exit_code=1)
		self.assertNotEqual(result.returncode, 0, "A failed version command must stop the recording step")

	def test_librespeed_empty_version_stops_recording(self):
		result = self.record_librespeed("")
		self.assertNotEqual(result.returncode, 0, "An empty version must stop the recording step")

	def test_librespeed_unknown_banner_is_not_a_toolchain_version(self):
		for banner in ("Licensed under GNU Lesser General Public License v3.0\n", "other-tool v1.0.15\n", "librespeed-cli Copyright\n"):
			with self.subTest(banner=banner):
				self.assertNotEqual(self.record_librespeed(banner).returncode, 0)


class VersionRegexContractTest(unittest.TestCase):
	def test_workflow_version_checks_equal_release_tags_rule(self):
		for name in ("ci", "docker-build"):
			patterns = VERSION_GREP_RE.findall(workflow(name))
			self.assertEqual(patterns, [release_tags.RELEASE_VERSION_RE.pattern], name)

	def test_workflow_version_checks_reject_the_reserved_build_form(self):
		for name in ("ci", "docker-build"):
			self.assertEqual(RESERVED_GREP_RE.findall(workflow(name)), [release_tags.BUILD_TAG_RE.pattern], name)

	def test_version_rule_samples(self):
		for version in ("1.2.3", "1.2.3-rc.1", "10.0.0-beta-2"):
			self.assertIsNotNone(release_tags.RELEASE_VERSION_RE.fullmatch(version), version)
		for version in ("v1.2.3", "1.2", "1.2.3-", "1.2.3+build", "1.2.3-rc..1"):
			self.assertIsNone(release_tags.RELEASE_VERSION_RE.fullmatch(version), version)


def sparse_paths(job: str) -> list[str] | None:
	"""Paths of the job's sparse checkout, or None for a full checkout."""
	lines = job.splitlines()
	for index, line in enumerate(lines):
		match = SPARSE_RE.match(line)
		if match is None:
			continue
		if not match.group(1):
			return [match.group(2).strip()]
		indent = len(lines[index + 1]) - len(lines[index + 1].lstrip())
		return [entry.strip() for entry in lines[index + 1 :] if entry.strip() and len(entry) - len(entry.lstrip()) >= indent]
	return None


def local_scripts(job: str) -> set[str]:
	"""Helper scripts the job invokes, plus the local modules the Python ones import."""
	pending = set(SCRIPT_REF_RE.findall(job))
	found: set[str] = set()
	while pending:
		name = pending.pop()
		found.add(name)
		if name.endswith(".py") and (SCRIPTS / name).is_file():
			for module in re.findall(r"^(?:from|import) (\w+)", (SCRIPTS / name).read_text(encoding="utf-8"), re.MULTILINE):
				if (SCRIPTS / f"{module}.py").is_file() and f"{module}.py" not in found:
					pending.add(f"{module}.py")
	return found


class CheckoutContractTest(unittest.TestCase):
	def test_sparse_checkout_contains_every_invoked_helper(self):
		for name in NAMES:
			for job_id, job in split_jobs(workflow(name))[1].items():
				paths = sparse_paths(job)
				if paths is None:
					continue
				for script in local_scripts(job):
					target = f".github/scripts/{script}"
					covered = any(target == path or target.startswith(path.rstrip("/") + "/") for path in paths)
					self.assertTrue(covered, f"{name}.yml job {job_id} runs {target} outside its sparse checkout {paths}")

	def test_release_jobs_separate_workflow_code_from_selected_source(self):
		source_files = {"meta": "/pyproject.toml", "build": None, "create-release": "/CHANGELOG.md"}
		for job_id, job in split_jobs(workflow("docker-build"))[1].items():
			if "environment: release" not in job:
				continue
			with self.subTest(job=job_id):
				checkouts = [step for step in re.split(r"(?m)^      - ", job) if "uses: actions/checkout@" in step]
				self.assertEqual(len(checkouts), 2 if job_id in source_files else 1)
				control = checkouts[0]
				self.assertIn("ref: ${{ github.workflow_sha }}", control)
				self.assertNotRegex(control, r"(?m)^\s+path:")
				self.assertEqual(sparse_paths(control), [".github/scripts"])
				for checkout in checkouts:
					self.assertIn("persist-credentials: false", checkout)
				if job_id in source_files:
					source = checkouts[1]
					self.assertIn("path: source", source)
					file = source_files[job_id]
					self.assertEqual(sparse_paths(source), [file] if file else None)
					if file:
						self.assertIn("sparse-checkout-cone-mode: false", source)


class PermissionContractTest(unittest.TestCase):
	EXPECTED_WRITES = frozenset(
		{
			("docker-build", "attest", "id-token"),
			("docker-build", "attest", "attestations"),
			("docker-build", "create-release", "contents"),
			("docs-build", "deploy", "pages"),
			("docs-build", "deploy", "id-token"),
		}
	)

	def test_write_permissions_are_exactly_the_known_set(self):
		writes = set()
		for name in NAMES:
			head, jobs = split_jobs(workflow(name))
			self.assertFalse([line for line in head.splitlines() if WRITE_RE.match(line)], f"{name}.yml grants write at workflow level")
			for job, block in jobs.items():
				writes.update((name, job, match.group(1)) for line in block.splitlines() if (match := WRITE_RE.match(line)))
		self.assertEqual(writes, self.EXPECTED_WRITES)

	def test_no_shorthand_or_flow_style_write_grant(self):
		# The block-style scan above would miss these forms.
		for name in NAMES:
			text = workflow(name)
			self.assertNotRegex(text, r"(?m)^\s*permissions:\s*write-all\b", name)
			self.assertNotRegex(text, r"(?m)^\s*permissions:\s*\{[^}]*:\s*write", name)


class ReleaseJobContractTest(unittest.TestCase):
	def test_fragment_cleanup_takes_arches_from_meta(self):
		block = job_block("docker-build", "cleanup-arch-tags")
		self.assertNotIn("download-artifact", block)
		self.assertIn("needs.meta.outputs.arches", block)

	def test_build_scans_before_the_push_login(self):
		block = job_block("docker-build", "build")
		steps = ("name: Trivy vulnerability scan", "name: Summarize Trivy report", "name: Log in to Docker Hub (push)")
		positions = [block.find(step) for step in steps]
		self.assertNotIn(-1, positions, positions)
		self.assertEqual(positions, sorted(positions))
		self.assertNotIn("secrets.DOCKERHUB_TOKEN", block[: positions[-1]])
		self.assertNotIn("continue-on-error", block)

	def test_push_goes_through_the_checked_push_command(self):
		block = job_block("docker-build", "build")
		self.assertIn("release_tags.py push-image", block)
		self.assertIn("EXPECTED_IMAGE_ID: ${{ steps.image.outputs.image_id }}", block)
		self.assertIn("release_tags.py record-image-id", block)
		for forbidden in ("docker push", "docker image inspect", "record-pushed-digest"):
			self.assertNotIn(forbidden, block)

	def test_attestation_follows_promote_and_pruning_and_gates_the_release(self):
		job = job_block("docker-build", "attest")
		self.assertIn("needs: [meta, create-manifest, promote, cleanup-arch-tags, cleanup-dockerhub-tags]", job)
		self.assertIn("subject-digest: ${{ env.INDEX_DIGEST }}", job)
		self.assertIn("INDEX_DIGEST: ${{ needs.create-manifest.outputs.index_digest }}", job)
		self.assertIn("push-to-registry: true", job)
		self.assertIn("create-storage-record: false", job)
		order = [job.find(step) for step in ("docker/login-action", "actions/attest@", "docker logout")]
		self.assertNotIn(-1, order)
		self.assertEqual(order, sorted(order))

	def test_release_notes_receive_the_trivy_ignore_file(self):
		block = job_block("docker-build", "create-release")
		self.assertIn('--ignorefile "${RUNNER_TEMP}/source-ignores.txt"', block)
		self.assertIn("HEAD:.trivyignore", block)

	def test_release_runs_the_ci_gate_first(self):
		ci = workflow("ci")
		self.assertRegex(ci, r'(?m)^  push:\n    branches:\n      - "\*\*"$')
		self.assertRegex(ci, r"(?m)^  workflow_dispatch:")
		workflow_call = ci.split("  workflow_call:\n", 1)[1].split("\npermissions:", 1)[0]
		self.assertIn("source_sha:", workflow_call)
		self.assertIn("RELEASE_TOKEN:\n        required: true", workflow_call)
		gate = job_block("docker-build", "ci")
		self.assertIn("uses: ./.github/workflows/ci.yml", gate)
		self.assertIn("RELEASE_TOKEN: ${{ secrets.RELEASE_TOKEN }}", gate)
		needs = re.search(r"(?m)^    needs: \[([^\]]*)\]$", job_block("docker-build", "build"))
		self.assertIsNotNone(needs, "build job has no needs list")
		self.assertTrue({"meta", "ci"} <= {item.strip() for item in needs.group(1).split(",")})


class TestedWheelsAreShippedWheelsContractTest(unittest.TestCase):
	"""The wheels the gate tests are the wheels the image installs: built once, never rebuilt or fetched later."""

	def test_test_legs_and_image_build_use_the_gate_wheels(self):
		jobs = split_jobs(workflow("ci"))[1]
		self.assertIn("wheels-${{ matrix.arch }}", jobs["wheels"])
		for name in ("check", "layout"):
			self.assertRegex(jobs[name], r"needs: .*\bwheels\b", name)
			self.assertIn("name: wheels-amd64", jobs[name], name)
			self.assertNotIn("RELEASE_TOKEN", jobs[name], name)
		build = job_block("docker-build", "build")
		self.assertIn("name: wheels-${{ matrix.arch }}", build)
		self.assertIn("private_wheels.py --lock source/uv.lock verify", build)
		self.assertIn("--build-context", build)
		self.assertNotIn("python_libraries_token", build)
		self.assertNotIn("RELEASE_TOKEN", build)


class LayoutBrowserMatrixContractTest(unittest.TestCase):
	"""Without pull requests the release gate is the only full-browser run, so it must select all three."""

	ALL = ("chromium", "firefox", "webkit")

	def test_branch_push_runs_chromium_and_webkit(self):
		for ref in ("refs/heads/main", "refs/heads/feature/v2.0.1"):
			self.assertEqual(layout_browsers("push", ref), ("chromium", "webkit"), ref)

	def test_pull_request_runs_all_browsers(self):
		self.assertEqual(layout_browsers("pull_request", "refs/pull/1/merge"), self.ALL)

	def test_release_gate_runs_all_browsers(self):
		# docker-build.yml calls ci.yml; the called workflow sees the caller's event and ref.
		self.assertIn("uses: ./.github/workflows/ci.yml", job_block("docker-build", "ci"))
		self.assertEqual(layout_browsers("push", "refs/tags/v2.0.1"), self.ALL)
		self.assertEqual(layout_browsers("workflow_dispatch", "refs/heads/main"), self.ALL)

	def test_manual_run_runs_all_browsers(self):
		self.assertEqual(layout_browsers("workflow_dispatch", "refs/heads/feature/v2.0.1"), self.ALL)

	def test_browser_matrix_lives_only_in_ci(self):
		for name in NAMES:
			if name != "ci":
				self.assertNotRegex(workflow(name), r"(?m)^\s+browser:", name)


class ToolingContractTest(unittest.TestCase):
	def test_no_trivy_result_defaults_to_zero(self):
		for name in NAMES:
			self.assertNotIn("|| echo 0", workflow(name), name)

	def test_actions_are_pinned_to_a_full_sha_with_version_comment(self):
		for name in NAMES:
			for line in workflow(name).splitlines():
				match = USES_RE.match(line)
				if match and not match.group(1).startswith("./"):
					self.assertRegex(f"{match.group(1)}{match.group(2)}", PINNED_RE, f"{name}.yml: {line.strip()}")

	def test_source_scan_installs_a_checksum_verified_trivy_before_scanning(self):
		block = job_block("ci", "source-scan")
		install, scan = block.find("install_trivy.py"), block.find("trivy fs")
		self.assertNotEqual(install, -1, "no install_trivy.py step in source-scan")
		self.assertLess(install, scan)
		self.assertRegex(block, r"TRIVY_VERSION: '\d+\.\d+\.\d+'")
		self.assertRegex(block, r"TRIVY_SHA256: [0-9a-f]{64}\n")

	def test_trivy_scans_write_the_complete_report_and_derive_the_verdict(self):
		for name in NAMES:
			text = workflow(name)
			self.assertNotRegex(text, r"(?m)^\s*version: ['\"]?latest", name)
			for forbidden in ("ignore-unfixed", "trivyignores", "exit-code: '1'", "severity: ", "--severity", "--ignorefile .trivyignore --timeout"):
				self.assertNotIn(forbidden, text, f"{name}.yml filters the Trivy report: {forbidden}")
			scans = len(re.findall(r"uses: aquasecurity/trivy-action@", text)) + text.count("trivy fs ")
			self.assertEqual(text.count("TRIVY_IGNOREFILE: /dev/null"), scans, name)
			self.assertEqual(len(re.findall(r"trivy_report\.py status", text)), scans, name)
			self.assertEqual(text.count("--fail-on-findings"), scans, name)
			self.assertEqual(len(re.findall(r"--ignorefile \S*\.trivyignore", text)), scans, name)

	def test_uv_version_equals_the_dockerfile_pin(self):
		dockerfile = (WORKFLOWS.parent.parent / "docker" / "Dockerfile").read_text(encoding="utf-8")
		pin = re.search(r"^ARG UV_IMAGE=\S+/uv:([0-9.]+)@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE)
		self.assertIsNotNone(pin, "docker/Dockerfile has no digest-pinned ARG UV_IMAGE")
		steps = sum(workflow(name).count("uses: astral-sh/setup-uv@") for name in NAMES)
		versions = [v for name in NAMES for v in SETUP_UV_VERSION_RE.findall(workflow(name))]
		self.assertGreater(steps, 0, "no setup-uv step found")
		self.assertEqual(len(versions), steps, "a setup-uv step without a pinned version")
		self.assertEqual(set(versions), {pin.group(1)})

	def test_release_token_helper_is_scoped_to_the_private_repository(self):
		for name in NAMES:
			text = workflow(name)
			# An unscoped helper is allowed only as the empty reset of runner helpers.
			for match in re.finditer(r"GIT_CONFIG_KEY_(\d+)=credential\.helper\b(.*)$", text, re.MULTILINE):
				self.assertRegex(match.group(2), rf"GIT_CONFIG_VALUE_{match.group(1)}=\s*$", f"{name}.yml unscoped helper")
			for index in re.findall(r"GIT_CONFIG_VALUE_(\d+)='[^']*RELEASE_TOKEN", text):
				self.assertIn(f"GIT_CONFIG_KEY_{index}={SCOPED_HELPER_KEY}", text, f"{name}.yml")
				self.assertIn("credential.useHttpPath GIT_CONFIG_VALUE_", text, f"{name}.yml")


class DependencyGateContractTest(unittest.TestCase):
	def test_gate_always_reports_and_needs_every_blocking_job(self):
		jobs = split_jobs(workflow("ci"))[1]
		block = jobs["dependency-gate"]
		self.assertIn("if: ${{ always() }}", block)
		needs = re.search(r"needs: \[([^\]]*)\]", block)
		self.assertIsNotNone(needs)
		listed = {name.strip() for name in needs.group(1).split(",")}
		# layout is excluded only while it is non-blocking (continue-on-error).
		blocking = {name for name, body in jobs.items() if name != "dependency-gate" and "continue-on-error: true" not in body}
		self.assertEqual(listed, blocking)


class ManualOverrideBuildContractTest(unittest.TestCase):
	def test_dispatch_exposes_only_branch_and_override_inputs(self):
		text = workflow("docker-build")
		dispatch = text.split("  workflow_dispatch:\n", 1)[1].split("\nconcurrency:", 1)[0]
		self.assertEqual(re.findall(r"(?m)^      ([a-z_]+):$", dispatch), ["branch", "override"])
		self.assertIn("default: main", dispatch)
		self.assertIn("default: false", dispatch)

	def test_selected_source_is_checked_and_used_by_ci_and_build_jobs(self):
		text = workflow("docker-build")
		self.assertIn("ref: ${{ inputs.branch && format('refs/heads/{0}', inputs.branch) || github.sha }}", text)
		self.assertIn("source_sha: ${{ steps.meta.outputs.source_sha }}", text)
		self.assertIn("source_sha: ${{ needs.meta.outputs.source_sha }}", job_block("docker-build", "ci"))
		self.assertIn("ref: ${{ needs.meta.outputs.source_sha }}", job_block("docker-build", "build"))
		self.assertIn("if: env.OVERRIDE_IMAGE != 'true'", job_block("docker-build", "meta"))
		self.assertIn("check-version-available", job_block("docker-build", "meta"))
		self.assertIn("check-override-safe", job_block("docker-build", "meta"))
		self.assertIn("Check that the GitHub release is available", job_block("docker-build", "meta"))
		self.assertIn("inputs.override != true", job_block("docker-build", "meta"))
		# Only a push that moves an existing tag turns override on without the switch; a new tag never does.
		moved = "OVERRIDE_IMAGE: ${{ inputs.override || (github.event_name == 'push' && !github.event.created) || 'false' }}"
		self.assertIn(moved, job_block("docker-build", "meta"))

	def test_override_cleanup_waits_for_tag_prune_and_release(self):
		job = job_block("docker-build", "prune-replaced-images")
		self.assertIn("needs.meta.outputs.override == 'true'", job)
		self.assertIn("needs.create-release.result == 'success'", job)
		self.assertIn("needs.cleanup-dockerhub-tags.result == 'success'", job)
		self.assertIn("dockerhub-before-override", job)
		self.assertIn("prune-replaced-image.cjs", job)
		self.assertIn("sparse-checkout: .github/scripts", job)

	def test_release_requires_arch_cleanup_and_only_skips_unneeded_tag_pruning(self):
		job = job_block("docker-build", "create-release")
		self.assertIn("needs: [meta, create-manifest, promote, attest, cleanup-arch-tags, cleanup-dockerhub-tags]", job)
		self.assertIn("needs.attest.result == 'success'", job)
		self.assertIn("needs.cleanup-arch-tags.result == 'success'", job)
		self.assertIn("needs.cleanup-dockerhub-tags.result == 'success'", job)
		self.assertIn("needs.cleanup-dockerhub-tags.result == 'skipped'", job)
		self.assertIn("needs.promote.outputs.is_newest == 'false'", job)
		self.assertIn("needs.meta.outputs.override == 'false'", job)
		meta = job_block("docker-build", "meta")
		self.assertIn("snapshotDockerHub", meta)
		self.assertIn("carryForwardDigests", meta)
		self.assertIn("findPreviousSnapshotRunId", meta)
		self.assertIn("run-id: ${{ steps.previous_snapshot.outputs.run_id }}", meta)
		self.assertIn("PREVIOUS_SNAPSHOT_RUN_ID: ${{ steps.previous_snapshot.outputs.run_id }}", meta)
		self.assertIn("if (process.env.PREVIOUS_SNAPSHOT_RUN_ID) {", meta)
		self.assertRegex(
			meta,
			r"PREVIOUS_SNAPSHOT_RUN_ID\) \{\s+//[^\n]*\n\s+"
			r"if \(!fs\.existsSync\(process\.env\.PREVIOUS_SNAPSHOT_PATH\)\) \{\s+throw new Error",
		)
		self.assertIn("actions: read", meta)
		self.assertIn("needs.meta.outputs.override == 'true'", job_block("docker-build", "cleanup-dockerhub-tags"))

	def test_docs_rebuild_follows_every_publishing_release_run(self):
		build = job_block("docs-build", "build")
		self.assertIn("github.event.workflow_run.conclusion == 'success'", build)
		self.assertIn("github.event.workflow_run.event == 'push'", build)
		self.assertIn("startsWith(github.event.workflow_run.head_branch, 'v')", build)
		self.assertIn("github.event.workflow_run.event == 'workflow_dispatch'", build)
		self.assertIn("github.event.workflow_run.head_branch == 'main'", build)
		self.assertIn("workflow_run.head_repository.full_name == github.repository", build)


if __name__ == "__main__":
	unittest.main()
