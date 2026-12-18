#!/usr/bin/env python3
#
# .github/scripts/test_release_tags.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release_tags
from release_tags import ReleaseTagsError

AMD = "sha256:" + "a" * 64
ARM = "sha256:" + "b" * 64
INDEX = "sha256:" + "c" * 64
OTHER = "sha256:" + "d" * 64
EXPECTED = {"linux/amd64": AMD, "linux/arm64": ARM}
IMAGE = "owner/wirebuddy"
CANDIDATE = "candidate-1.8.0-42-1"


def page(names, next_url=None):
	return 200, json.dumps({"results": [{"name": n} for n in names], "next": next_url}).encode()


class VersionRuleTest(unittest.TestCase):
	def test_override_guard_refuses_existing_image_tags(self):
		release_tags.require_version_available("1.8.0", ["1.7.0", "latest"])
		with self.assertRaisesRegex(release_tags.ReleaseTagsError, "enable override"):
			release_tags.require_version_available("1.8.0", ["1.8.0", "latest"])

	def test_full_override_must_not_remove_a_newer_latest(self):
		with self.assertRaisesRegex(release_tags.ReleaseTagsError, "latest must remain greatest"):
			release_tags.require_override_safe("1.8.0", ["1.8.0", "1.9.0", "latest"], "image")

		def matching_latest(reference):
			return ("sha256:" + "a" * 64, {}) if reference.endswith((":latest", ":1.8.0")) else ("sha256:" + "b" * 64, {})

		release_tags.require_override_safe("1.8.0", ["1.8.0", "latest"], "image", matching_latest)

		def mismatching_latest(reference):
			return "sha256:" + ("b" if reference.endswith(":latest") else "a") * 64, {}

		with self.assertRaisesRegex(release_tags.ReleaseTagsError, "latest does not match"):
			release_tags.require_override_safe("1.8.0", ["1.8.0", "latest"], "image", mismatching_latest)
		release_tags.require_override_safe("1.9.0-rc.1", ["1.8.0", "latest"], "image", lambda _ref: self.fail("prerelease overrides preserve latest"))
		release_tags.require_override_safe("1.8.0", ["1.8.0", "2.0.0-rc.1", "latest"], "image", matching_latest)

	def test_override_resumes_a_promotion_that_stopped_before_latest(self):
		def digests(mapping):
			return lambda reference: (mapping[reference.rsplit(":", 1)[1]], {})

		interrupted = digests({"latest": AMD, "1.7.0": AMD, "1.8.0": ARM})
		release_tags.require_override_safe("1.8.0", ["1.7.0", "1.8.0", "latest"], "image", interrupted)
		# Only the version being overridden may be ahead of latest, and latest must be the stable release before it.
		with self.assertRaisesRegex(ReleaseTagsError, "latest does not match"):
			release_tags.require_override_safe("1.8.0", ["1.7.0", "1.8.0", "latest"], "image", digests({"latest": OTHER, "1.7.0": AMD, "1.8.0": ARM}))
		with self.assertRaisesRegex(ReleaseTagsError, "latest does not match"):
			release_tags.require_override_safe("1.8.0", ["1.8.0", "latest"], "image", digests({"latest": AMD, "1.8.0": ARM}))

	def test_fragments_candidates_and_latest_are_not_releases(self):
		for tag in ("1.8.0-amd64", "1.8.0-rc.1-arm64", "latest", CANDIDATE, "sha-abc"):
			self.assertIsNone(release_tags.version_key(tag), tag)

	def test_prerelease_ordering(self):
		key = release_tags.version_key
		self.assertGreater(key("1.7.0-rc.10"), key("1.7.0-rc.2"))
		self.assertLess(key("1.7.0-rc.1"), key("1.7.0"))
		self.assertEqual(key("1.7"), key("1.7.0"))

	def test_newer_prerelease_blocks_is_newest(self):
		self.assertEqual(release_tags.newer_release_tags("1.7.0", ["1.7.0", "1.8.0-rc.1", "latest"]), ["1.8.0-rc.1"])

	def test_own_fragments_do_not_block_a_prerelease(self):
		tags = ["1.8.0-rc.1", "1.8.0-rc.1-amd64", "1.8.0-rc.1-arm64", "candidate-1.8.0-rc.1-1-1"]
		self.assertEqual(release_tags.newer_release_tags("1.8.0-rc.1", tags), [])

	def test_release_version_must_be_strict(self):
		for bad in ("1.8", "v1.8.0", "1.8.0-", "1.8.0-amd64", "1.8.0-build.3", ""):
			with self.assertRaises(ReleaseTagsError, msg=bad):
				release_tags.release_version_key(bad)

	def test_newest_stable_tag(self):
		self.assertEqual(release_tags.newest_stable_tag(["1.7.0", "1.10.0", "1.11.0-rc.1", "latest"]), "1.10.0")
		with self.assertRaises(ReleaseTagsError):
			release_tags.newest_stable_tag(["1.8.0-rc.1", "latest"])

	def test_rescan_subject_falls_back_to_latest_after_a_prerelease(self):
		self.assertEqual(release_tags.rescan_subject(["1.7.0", "1.8.0-rc.1", "latest"]), "1.7.0")
		# What the pruning leaves after a newest prerelease: no stable version tag, latest unchanged.
		self.assertEqual(release_tags.rescan_subject(["1.8.0-rc.1", "latest"]), "latest")
		with self.assertRaises(ReleaseTagsError):
			release_tags.rescan_subject(["1.8.0-rc.1"])

	def test_candidate_tag_shape(self):
		self.assertEqual(release_tags.candidate_tag("1.8.0", "42", "1"), CANDIDATE)
		with self.assertRaises(ReleaseTagsError):
			release_tags.check_candidate_tag("1.8.0", "candidate-1.7.0-42-1")
		with self.assertRaises(ReleaseTagsError):
			release_tags.candidate_tag("1.8.0", "42;rm", "1")


class MatrixTest(unittest.TestCase):
	def entry(self, arch, platform=None):
		return {"arch": arch, "runner": "ubuntu-latest", "platform": platform or f"linux/{arch}"}

	def test_valid_matrix(self):
		matrix, arches = release_tags.validate_matrix(json.dumps({"include": [self.entry("amd64"), self.entry("arm64")]}))
		self.assertEqual(arches, ("amd64", "arm64"))
		self.assertNotIn(" ", matrix)

	def test_rejects_missing_arch_wrong_platform_and_extra_keys(self):
		bad = [
			{"include": [self.entry("amd64")]},
			{"include": [self.entry("amd64"), self.entry("arm64", "linux/amd64")]},
			{"include": [self.entry("amd64"), {**self.entry("arm64"), "extra": "x"}]},
			{"include": [self.entry("amd64"), self.entry("arm64"), self.entry("arm64")]},
		]
		for matrix in bad:
			with self.assertRaises(ReleaseTagsError, msg=matrix):
				release_tags.validate_matrix(json.dumps(matrix))


class DigestAndManifestTest(unittest.TestCase):
	def setUp(self):
		self.tmp = tempfile.TemporaryDirectory(prefix="release-tags-test-")
		self.addCleanup(self.tmp.cleanup)
		self.dir = Path(self.tmp.name)

	def test_expected_manifest(self):
		(self.dir / "amd64").write_text(AMD + "\n")
		(self.dir / "arm64").write_text(ARM)
		self.assertEqual(release_tags.expected_manifest(self.dir, ("amd64", "arm64")), EXPECTED)
		(self.dir / "riscv64").write_text(AMD)
		with self.assertRaises(ReleaseTagsError):
			release_tags.expected_manifest(self.dir, ("amd64", "arm64"))

	def test_missing_or_invalid_digest(self):
		(self.dir / "amd64").write_text("sha256:short")
		with self.assertRaises(ReleaseTagsError):
			release_tags.expected_manifest(self.dir, ("amd64", "arm64"))

	def inspection(self, manifests):
		return json.dumps({"digest": INDEX, "manifests": manifests})

	def test_parse_inspection_ignores_attestations_and_rejects_duplicates(self):
		manifests = [
			{"digest": AMD, "platform": {"os": "linux", "architecture": "amd64"}},
			{"digest": ARM, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
			{"digest": OTHER, "platform": {"os": "unknown", "architecture": "unknown"}},
		]
		self.assertEqual(release_tags.parse_manifest_inspection(self.inspection(manifests)), (INDEX, EXPECTED))
		manifests.append({"digest": OTHER, "platform": {"os": "linux", "architecture": "amd64"}})
		with self.assertRaises(ReleaseTagsError):
			release_tags.parse_manifest_inspection(self.inspection(manifests))

	def test_verify_manifest_rejects_missing_and_extra_platform(self):
		with self.assertRaises(ReleaseTagsError):
			release_tags.verify_manifest(EXPECTED, {"linux/amd64": AMD}, "ref")
		with self.assertRaises(ReleaseTagsError):
			release_tags.verify_manifest(EXPECTED, {**EXPECTED, "linux/riscv64": OTHER}, "ref")

	def test_push_digest(self):
		output = f"abc: Pushed\n1.8.0-amd64: digest: {AMD} size: 1234\n"
		self.assertEqual(release_tags.parse_push_digest(output), AMD)
		with self.assertRaises(ReleaseTagsError):
			release_tags.parse_push_digest("no digest here")

	def test_create_candidate_verifies_read_back(self):
		created = []
		index = release_tags.create_candidate(
			IMAGE, "1.8.0", CANDIDATE, EXPECTED, create=lambda ref, src: created.append((ref, src)), inspect=lambda _ref: (INDEX, EXPECTED)
		)
		self.assertEqual(index, INDEX)
		self.assertEqual(created, [(f"{IMAGE}:{CANDIDATE}", [f"{IMAGE}@{AMD}", f"{IMAGE}@{ARM}"])])
		with self.assertRaises(ReleaseTagsError):
			release_tags.create_candidate(IMAGE, "1.8.0", CANDIDATE, EXPECTED, create=lambda *_: None, inspect=lambda _ref: (INDEX, {"linux/amd64": AMD}))

	def test_resolve_platforms(self):
		index, matrix = release_tags.resolve_platforms("ref", "linux/amd64 linux/arm64", inspect=lambda _ref: (INDEX, EXPECTED))
		self.assertEqual(index, INDEX)
		self.assertEqual(matrix["include"], [{"arch": "amd64", "digest": AMD}, {"arch": "arm64", "digest": ARM}])
		with self.assertRaises(ReleaseTagsError):
			release_tags.resolve_platforms("ref", "linux/amd64 linux/arm64", inspect=lambda _ref: (INDEX, {"linux/amd64": AMD}))


class RescanResolveTest(unittest.TestCase):
	"""The rescan always scans `latest`; a release mismatch is reported, never a reason to skip the scan."""

	def run_resolve(self, served):
		def docker(arguments, **_kwargs):
			index, children = served[arguments[3]]
			manifests = [{"digest": digest, "platform": {"os": "linux", "architecture": name.split("/")[1]}} for name, digest in children.items()]
			return json.dumps({"digest": index, "manifests": manifests})

		with tempfile.TemporaryDirectory() as tmp:
			output = Path(tmp) / "output"
			env = {"VERSION": "1.8.0", "IMAGE_NAME": IMAGE, "EXPECTED_PLATFORMS": "linux/amd64 linux/arm64", "GITHUB_OUTPUT": str(output)}
			with patch.dict(os.environ, env), patch.object(release_tags, "docker_command", side_effect=docker):
				self.assertEqual(release_tags.run_resolve(), 0)
			return dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())

	def test_matching_release_scans_latest_without_mismatch(self):
		outputs = self.run_resolve({f"{IMAGE}:latest": (INDEX, EXPECTED), f"{IMAGE}:1.8.0": (INDEX, EXPECTED)})
		self.assertEqual(outputs["index_digest"], INDEX)
		self.assertEqual(json.loads(outputs["matrix"])["include"], [{"arch": "amd64", "digest": AMD}, {"arch": "arm64", "digest": ARM}])
		self.assertEqual(outputs["mismatch"], "")

	def test_mismatching_release_still_scans_latest_and_reports_both_digests(self):
		latest_children = {"linux/amd64": OTHER, "linux/arm64": ARM}
		outputs = self.run_resolve({f"{IMAGE}:latest": (OTHER, latest_children), f"{IMAGE}:1.8.0": (INDEX, EXPECTED)})
		self.assertEqual(outputs["index_digest"], OTHER)
		self.assertEqual(json.loads(outputs["matrix"])["include"][0], {"arch": "amd64", "digest": OTHER})
		for part in (f"{IMAGE}:latest", OTHER, "1.8.0", INDEX):
			self.assertIn(part, outputs["mismatch"])

	def test_uninspectable_release_tag_is_a_mismatch_not_an_abort(self):
		def inspect(_ref):
			raise ReleaseTagsError("Docker command failed with exit code 1")

		self.assertIn("could not be inspected", release_tags.latest_mismatch(IMAGE, "1.8.0", INDEX, inspect=inspect))

	def test_latest_fallback_has_nothing_to_compare(self):
		self.assertEqual(release_tags.latest_mismatch(IMAGE, "latest", INDEX, inspect=self.fail), "")

	def test_latest_with_wrong_platform_set_still_fails_the_resolve(self):
		with self.assertRaises(ReleaseTagsError):
			self.run_resolve({f"{IMAGE}:latest": (INDEX, {"linux/amd64": AMD}), f"{IMAGE}:1.8.0": (INDEX, EXPECTED)})

	def test_require_consistent_fails_only_on_a_mismatch(self):
		with patch.dict(os.environ, {"RELEASE_MISMATCH": ""}):
			self.assertEqual(release_tags.run_require_consistent(), 0)
		with patch.dict(os.environ, {"RELEASE_MISMATCH": f"{IMAGE}:latest serves {OTHER}"}), self.assertRaisesRegex(ReleaseTagsError, OTHER):
			release_tags.run_require_consistent()


class ListingTest(unittest.TestCase):
	base = "https://hub.docker.com/v2/namespaces/owner/repositories/wirebuddy/tags"

	def run_listing(self, responses, allow_empty=False):
		calls = []

		def request(url, **kwargs):
			calls.append((url, kwargs))
			return responses.pop(0)

		return release_tags.list_published_tags("owner", "tok", allow_empty=allow_empty, request=request), calls

	def test_follows_pagination_with_token(self):
		tags, calls = self.run_listing([page(["1.7.0"], f"{self.base}?page=2"), page(["latest"])])
		self.assertEqual(tags, ["1.7.0", "latest"])
		self.assertEqual(calls[0][1]["headers"], {"Authorization": "Bearer tok"})

	def test_unauthenticated_listing_sends_no_header(self):
		calls = []
		release_tags.list_published_tags("owner", None, allow_empty=False, request=lambda _url, **kw: calls.append(kw) or page([]))
		self.assertEqual(calls[0]["headers"], {})

	def test_first_page_404_only_with_allow_empty(self):
		self.assertEqual(self.run_listing([(404, b"")], allow_empty=True)[0], [])
		with self.assertRaises(ReleaseTagsError):
			self.run_listing([(404, b"")])
		with self.assertRaises(ReleaseTagsError):
			self.run_listing([page(["1.7.0"], f"{self.base}?page=2"), (404, b"")], allow_empty=True)

	def test_malformed_and_foreign_pagination_fail(self):
		for responses in (
			[(200, b"not json")],
			[(200, json.dumps({"next": None}).encode())],
			[page(["1.7.0"], "https://evil.example/v2/x")],
			[page(["1.7.0"], self.base + "?page_size=100")],
		):
			with self.assertRaises(ReleaseTagsError):
				self.run_listing(responses)

	def test_delete_tag_statuses(self):
		self.assertTrue(release_tags.delete_tag("owner", "tok", "1.7.0", request=lambda _url, **_kw: (204, b"")))
		self.assertFalse(release_tags.delete_tag("owner", "tok", "1.7.0", request=lambda _url, **_kw: (404, b"")))
		with self.assertRaises(ReleaseTagsError):
			release_tags.delete_tag("owner", "tok", "../x", request=lambda _url, **_kw: (204, b""))

	def test_hub_url_must_be_https_docker_hub(self):
		for url in ("http://hub.docker.com/v2/", "https://hub.docker.com.evil/v2/", "https://user:pw@hub.docker.com/v2/"):
			with self.assertRaises(ReleaseTagsError):
				release_tags.check_hub_url(url)


class PromoteTest(unittest.TestCase):
	def setUp(self):
		self.events = []
		self.tags = {CANDIDATE: INDEX}

	def inspect(self, reference):
		self.events.append(("inspect", reference))
		tag = reference.rsplit(":", 1)[1]
		return self.tags[tag], EXPECTED

	def retag(self, _image, tag, digest):
		self.events.append(("tag", tag))
		self.tags[tag] = digest

	def listing(self, tags):
		def list_tags():
			self.events.append(("list",))
			return tags

		return list_tags

	def promote(self, version, published, candidate=CANDIDATE):
		return release_tags.promote_release(
			IMAGE, version, candidate, INDEX, EXPECTED, list_tags=self.listing(published), inspect=self.inspect, retag=self.retag
		)

	def test_newest_stable_moves_latest_after_verifying_candidate(self):
		self.assertEqual(self.promote("1.8.0", ["1.7.0", "latest"]), (True, True))
		self.assertEqual(self.events[0], ("inspect", f"{IMAGE}:{CANDIDATE}"))
		self.assertEqual(self.events[1], ("list",))
		first_write = next(i for i, e in enumerate(self.events) if e[0] == "tag")
		self.assertGreater(first_write, 2)
		self.assertEqual(self.tags["1.8.0"], INDEX)
		self.assertEqual(self.tags["latest"], INDEX)

	def test_older_rerun_republishes_version_but_not_latest(self):
		candidate = "candidate-1.7.0-42-1"
		self.tags[candidate] = INDEX
		self.tags["1.7.0"] = OTHER
		self.assertEqual(self.promote("1.7.0", ["1.7.0", "1.8.0", "latest"], candidate), (False, False))
		self.assertEqual(self.tags["1.7.0"], INDEX)
		self.assertNotIn("latest", self.tags)

	def test_prerelease_never_moves_latest(self):
		candidate = "candidate-1.9.0-rc.1-42-1"
		self.tags[candidate] = INDEX
		self.assertEqual(self.promote("1.9.0-rc.1", ["1.8.0", "latest"], candidate), (True, False))
		self.assertNotIn("latest", self.tags)

	def test_stable_release_moves_latest_when_only_a_newer_prerelease_exists(self):
		version = "1.9.0"
		candidate = release_tags.candidate_tag(version, "42", "1")
		self.tags[candidate] = INDEX
		result = release_tags.promote_release(
			IMAGE, version, candidate, INDEX, EXPECTED, list_tags=self.listing(["1.8.0", "2.0.0-rc.1", "latest"]), inspect=self.inspect, retag=self.retag
		)
		self.assertEqual(result, (False, True))
		self.assertEqual(self.tags["latest"], INDEX)

	def test_interrupted_latest_write_resumes_on_override(self):
		self.tags["1.7.0"] = AMD
		self.tags["latest"] = AMD
		should_fail = True

		def fail_first_latest_write(_image, tag, digest):
			nonlocal should_fail
			if tag == "latest" and should_fail:
				should_fail = False
				raise ReleaseTagsError("latest write interrupted")
			self.retag(_image, tag, digest)

		with self.assertRaisesRegex(ReleaseTagsError, "latest write interrupted"):
			release_tags.promote_release(
				IMAGE, "1.8.0", CANDIDATE, INDEX, EXPECTED, list_tags=lambda: list(self.tags), inspect=self.inspect, retag=fail_first_latest_write
			)
		self.assertEqual(self.tags["1.8.0"], INDEX)
		self.assertEqual(self.tags["latest"], AMD)
		release_tags.require_override_safe("1.8.0", list(self.tags), IMAGE, inspect=self.inspect)
		release_tags.promote_release(IMAGE, "1.8.0", CANDIDATE, INDEX, EXPECTED, list_tags=lambda: list(self.tags), inspect=self.inspect, retag=self.retag)
		self.assertEqual(self.tags["latest"], INDEX)

	def test_candidate_change_between_reads_aborts_before_any_write(self):
		def list_tags():
			self.tags[CANDIDATE] = OTHER
			return ["1.7.0"]

		with self.assertRaises(ReleaseTagsError):
			release_tags.promote_release(IMAGE, "1.8.0", CANDIDATE, INDEX, EXPECTED, list_tags=list_tags, inspect=self.inspect, retag=self.retag)
		self.assertNotIn(("tag", "1.8.0"), self.events)

	def test_wrong_candidate_digest_fails_before_listing(self):
		self.tags[CANDIDATE] = OTHER
		with self.assertRaises(ReleaseTagsError):
			self.promote("1.8.0", ["1.7.0"])
		self.assertNotIn(("list",), self.events)

	def test_version_tag_read_back_must_match(self):
		def bad_retag(_image, tag, _digest):
			self.tags[tag] = OTHER

		with self.assertRaises(ReleaseTagsError):
			release_tags.promote_release(IMAGE, "1.8.0", CANDIDATE, INDEX, EXPECTED, list_tags=list, inspect=self.inspect, retag=bad_retag)


class CleanupAndPruneTest(unittest.TestCase):
	def test_fragment_tags_are_only_this_release(self):
		self.assertEqual(release_tags.fragment_tags("1.8.0", ("amd64", "arm64"), None), ["1.8.0-amd64", "1.8.0-arm64"])
		self.assertEqual(release_tags.fragment_tags("1.8.0", ("amd64", "arm64"), CANDIDATE)[-1], CANDIDATE)
		with self.assertRaises(ReleaseTagsError):
			release_tags.fragment_tags("1.8.0", ("amd64", "arm64"), "1.7.0")

	def test_cleanup_tolerates_absent_and_propagates_errors(self):
		release_tags.cleanup_fragments(["a", "b"], lambda tag: tag == "a")

		def failing(_tag):
			raise ReleaseTagsError("HTTP 500")

		with self.assertRaises(ReleaseTagsError):
			release_tags.cleanup_fragments(["a"], failing)

	def make_registry(self, tags):
		state = set(tags)

		def delete(tag):
			existed = tag in state
			state.discard(tag)
			return existed

		return state, (lambda: sorted(state)), delete, (lambda tag: tag in state)

	def test_prune_keeps_version_and_latest(self):
		state, list_tags, delete, present = self.make_registry(["1.7.0", "1.8.0", "latest", "candidate-1.7.0-1-1"])
		deleted = release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None)
		self.assertEqual(sorted(deleted), ["1.7.0", "candidate-1.7.0-1-1"])
		self.assertEqual(state, {"1.8.0", "latest"})

	def test_override_prune_removes_all_tags_except_version_and_latest(self):
		state, list_tags, delete, present = self.make_registry(["1.7.0", "1.8.0", "1.8.0-build.3", "latest"])
		deleted = release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=True)
		self.assertEqual(set(deleted), {"1.7.0", "1.8.0-build.3"})
		self.assertEqual(state, {"1.8.0", "latest"})

	def test_override_prune_removes_newer_prereleases_but_guards_higher_stable(self):
		state, list_tags, delete, present = self.make_registry(["1.8.0", "2.0.0-rc.1", "latest"])
		release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=True)
		self.assertEqual(state, {"1.8.0", "latest"})
		state, list_tags, delete, present = self.make_registry(["1.8.0", "1.9.0", "latest"])
		with self.assertRaisesRegex(ReleaseTagsError, "newer stable releases"):
			release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=True)
		self.assertEqual(state, {"1.8.0", "1.9.0", "latest"})

	def test_prerelease_override_preserves_highest_stable_alias(self):
		state, list_tags, delete, present = self.make_registry(["1.8.0", "1.9.0-rc.1", "latest"])
		release_tags.prune_tags("1.9.0-rc.1", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=True)
		self.assertEqual(state, {"1.8.0", "1.9.0-rc.1", "latest"})

	def test_prerelease_prune_keeps_the_stable_tag_latest_serves(self):
		for clear_all in (False, True):
			state, list_tags, delete, present = self.make_registry(["1.6.0", "1.7.0", "1.8.0-rc.1", "1.8.0-rc.0", "latest"])
			deleted = release_tags.prune_tags("1.8.0-rc.1", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=clear_all)
			self.assertEqual(set(deleted), {"1.6.0", "1.8.0-rc.0"})
			self.assertEqual(state, {"1.7.0", "1.8.0-rc.1", "latest"})

	def test_prune_refuses_when_newer_release_appears(self):
		state, list_tags, delete, present = self.make_registry(["1.7.0", "1.8.0", "1.9.0-rc.1", "latest"])
		with self.assertRaises(ReleaseTagsError):
			release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None)
		self.assertIn("1.7.0", state)
		deleted = release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None, clear_all=True)
		self.assertEqual(set(deleted), {"1.7.0", "1.9.0-rc.1"})
		self.assertEqual(state, {"1.8.0", "latest"})

	def test_prune_fails_on_remaining_tag_and_missing_latest(self):
		_, list_tags, delete, present = self.make_registry(["1.8.0", "latest", "1.7.0"])
		with self.assertRaises(ReleaseTagsError):
			release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=lambda _tag: True, present=lambda _tag: False, sleep=lambda _: None)
		_, list_tags, delete, present = self.make_registry(["1.8.0"])
		with self.assertRaises(ReleaseTagsError):
			release_tags.prune_tags("1.8.0", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None)
		_, list_tags, delete, present = self.make_registry(["1.9.0-rc.1"])
		release_tags.prune_tags("1.9.0-rc.1", list_tags=list_tags, delete=delete, present=present, sleep=lambda _: None)

	def test_deletion_must_propagate(self):
		with self.assertRaises(ReleaseTagsError):
			release_tags.wait_until_absent(lambda _tag: True, "1.7.0", attempts=2, sleep=lambda _: None)


SOURCE = "1" * 40
BASE = "python:3.14-slim@sha256:" + "e" * 64


class MaintenanceIdentityTest(unittest.TestCase):
	def test_build_tags_are_evidence_not_releases(self):
		for tag in ("1.8.0-build.1", "1.8.0-build.42", "1.8.0-build.42-amd64", "candidate-1.8.0-build.42"):
			self.assertIsNone(release_tags.version_key(tag), tag)
		self.assertEqual(release_tags.newer_release_tags("1.7.0", ["1.7.0", "1.7.0-build.3"]), [])
		self.assertEqual(release_tags.newest_stable_tag(["1.8.0", "1.8.0-build.3", "1.7.0"]), "1.8.0")
		with self.assertRaises(ReleaseTagsError):
			release_tags.release_version_key("1.8.0-build.1")

	def test_tag_names_and_generations(self):
		self.assertEqual(release_tags.build_tag("1.8.0", 42), "1.8.0-build.42")
		self.assertEqual(release_tags.maintenance_candidate_tag("1.8.0", 42), "candidate-1.8.0-build.42")
		self.assertEqual(release_tags.check_candidate_tag("1.8.0", "candidate-1.8.0-build.42"), "candidate-1.8.0-build.42")
		for bad in ("candidate-1.7.0-build.42", "candidate-1.8.0-build.0", "1.8.0-build.42"):
			with self.assertRaises(ReleaseTagsError, msg=bad):
				release_tags.check_candidate_tag("1.8.0", bad)
		tags = ["1.8.0", "1.8.0-build.2", "1.8.0-build.10", "1.7.0-build.99", "candidate-1.8.0-build.11", "candidate-1.8.0-1-1"]
		self.assertEqual(release_tags.build_generations("1.8.0", tags), {2, 10})
		self.assertEqual(release_tags.candidate_generations("1.8.0", tags), {11})
		for bad in ("0", "01", "x", ""):
			with self.assertRaises(ReleaseTagsError, msg=bad):
				release_tags.parse_generation(bad)

	def test_intent_depends_on_source_and_rebuild_token_only(self):
		base = release_tags.build_intent("1.8.0", SOURCE, "")
		self.assertEqual(base, release_tags.build_intent("1.8.0", SOURCE, ""))
		self.assertNotEqual(base, release_tags.build_intent("1.8.0", "2" * 40, ""))
		self.assertNotEqual(base, release_tags.build_intent("1.8.0", SOURCE, "os-2026-12"))
		for source, token in (("abc", ""), (SOURCE, "bad token")):
			with self.assertRaises(ReleaseTagsError):
				release_tags.build_intent("1.8.0", source, token)

	def test_inputs_record_source_version_base_and_rebuild_inputs(self):
		record = json.loads(release_tags.build_inputs("1.8.0", SOURCE, BASE, "2" * 40, "2026-12-11", "t1"))
		self.assertEqual(
			record, {"version": "1.8.0", "source": SOURCE, "base": BASE, "wireguard_tools": "2" * 40, "apt_cache_date": "2026-12-11", "rebuild": "t1"}
		)
		with self.assertRaises(ReleaseTagsError):
			release_tags.build_inputs("1.8.0", SOURCE, "python:3.14-slim", "2" * 40, "2026-12-11", "")

	def test_intent_label_parsing(self):
		label = release_tags.INTENT_LABEL
		single = json.dumps({"config": {"Labels": {label: "abc"}}})
		multi = json.dumps({"linux/amd64": {"config": {"Labels": {label: "abc"}}}, "linux/arm64": {"config": {"Labels": {label: "abc"}}}})
		self.assertEqual(release_tags.parse_intent_label(single), "abc")
		self.assertEqual(release_tags.parse_intent_label(multi), "abc")
		self.assertIsNone(release_tags.parse_intent_label(json.dumps({"config": {"Labels": {label: ""}}})))
		disagree = json.dumps({"a": {"config": {"Labels": {label: "x"}}}, "b": {"config": {"Labels": {label: "y"}}}})
		with self.assertRaises(ReleaseTagsError):
			release_tags.parse_intent_label(disagree)

	def test_eligibility_holds_unreleased_and_prerelease_versions(self):
		release_tags.check_maintenance_eligible("1.8.0", ["1.8.0", "latest"])
		for version, tags in (("1.9.0", ["1.8.0"]), ("1.9.0-rc.1", ["1.9.0-rc.1"])):
			with self.assertRaisesRegex(ReleaseTagsError, "held"):
				release_tags.check_maintenance_eligible(version, tags)

	def test_fragment_and_prune_handle_build_tags(self):
		arches = ("amd64", "arm64")
		self.assertEqual(release_tags.fragment_tags("1.8.0", arches, None, 3), ["1.8.0-build.3-amd64", "1.8.0-build.3-arm64"])
		with self.assertRaises(ReleaseTagsError):
			release_tags.fragment_tags("1.8.0", arches, "1.8.0-build.3")
		published = ["1.8.0", "latest", "1.8.0-build.1", "1.8.0-build.2", "1.7.0-build.5", "1.8.0-build.2-amd64"]
		deleted = []
		release_tags.prune_tags(
			"1.8.0",
			list_tags=lambda: [t for t in published if t not in deleted],
			delete=lambda tag: deleted.append(tag) or True,
			present=lambda _tag: False,
		)
		self.assertEqual(sorted(deleted), ["1.7.0-build.5", "1.8.0-build.2-amd64"])


class GenerationAllocationTest(unittest.TestCase):
	INTENT = "i" * 32

	def allocate(self, tags, intents):
		return release_tags.allocate_generation("1.8.0", self.INTENT, tags, intent_of=intents.get)

	def test_first_build_gets_generation_one(self):
		self.assertEqual(self.allocate(["1.8.0", "latest"], {}), ("build", 1, ""))

	def test_new_generation_follows_the_highest_published_or_pending(self):
		tags = ["1.8.0", "1.8.0-build.4", "candidate-1.8.0-build.6"]
		self.assertEqual(self.allocate(tags, {}), ("build", 7, ""))

	def test_recorded_candidate_of_the_same_intent_is_resumed(self):
		tags = ["1.8.0", "1.8.0-build.4", "candidate-1.8.0-build.5"]
		intents = {"1.8.0-build.4": "other", "candidate-1.8.0-build.5": self.INTENT}
		self.assertEqual(self.allocate(tags, intents), ("resume", 5, "candidate-1.8.0-build.5"))

	def test_published_build_of_the_same_intent_resumes_the_remaining_stages(self):
		tags = ["1.8.0", "1.8.0-build.4"]
		self.assertEqual(self.allocate(tags, {"1.8.0-build.4": self.INTENT}), ("resume", 4, "1.8.0-build.4"))

	def test_stale_candidate_below_the_published_generation_is_not_resumed(self):
		tags = ["1.8.0", "1.8.0-build.4", "candidate-1.8.0-build.3"]
		self.assertEqual(self.allocate(tags, {"candidate-1.8.0-build.3": self.INTENT}), ("build", 5, ""))

	def test_candidate_with_another_intent_is_skipped_not_reused(self):
		tags = ["1.8.0", "candidate-1.8.0-build.2"]
		self.assertEqual(self.allocate(tags, {"candidate-1.8.0-build.2": "other"}), ("build", 3, ""))


class MaintenancePromoteTest(unittest.TestCase):
	SOURCE_TAG = "candidate-1.8.0-build.5"

	def setUp(self):
		self.events = []
		self.tags = {self.SOURCE_TAG: INDEX, "1.8.0": OTHER, "latest": OTHER, "1.8.0-build.4": OTHER}

	def inspect(self, reference):
		self.events.append(("inspect", reference.rsplit(":", 1)[1]))
		return self.tags[reference.rsplit(":", 1)[1]], EXPECTED

	def retag(self, _image, tag, digest):
		self.events.append(("tag", tag))
		self.tags[tag] = digest

	def promote(self, *, generation=5, source=None, extra_listing=()):
		return release_tags.promote_maintenance(
			IMAGE,
			"1.8.0",
			generation,
			source or self.SOURCE_TAG,
			INDEX,
			EXPECTED,
			list_tags=lambda: [tag for tag in self.tags if tag != "latest"] + ["latest"] + list(extra_listing),
			inspect=self.inspect,
			retag=self.retag,
		)

	def written(self):
		return [tag for kind, *rest in self.events if kind == "tag" for tag in rest]

	def test_build_tag_then_version_then_latest(self):
		self.assertTrue(self.promote())
		self.assertEqual(self.written(), ["1.8.0-build.5", "1.8.0", "latest"])
		self.assertEqual({self.tags[t] for t in ("1.8.0-build.5", "1.8.0", "latest")}, {INDEX})

	def test_same_generation_and_digest_is_a_no_op(self):
		self.promote()
		self.events.clear()
		self.assertTrue(self.promote(source="1.8.0-build.5"))
		self.assertEqual(self.written(), [])

	def test_interrupted_run_writes_only_the_remaining_stages(self):
		self.tags.update({"1.8.0-build.5": INDEX, "1.8.0": INDEX})
		self.promote()
		self.assertEqual(self.written(), ["latest"])

	def test_older_generation_cannot_supersede_a_newer_one(self):
		self.tags["1.8.0-build.7"] = OTHER
		with self.assertRaisesRegex(ReleaseTagsError, "refusing to supersede"):
			self.promote()
		self.assertEqual(self.written(), [])

	def test_different_digest_for_an_immutable_build_tag_is_a_conflict(self):
		self.tags["1.8.0-build.5"] = OTHER
		with self.assertRaisesRegex(ReleaseTagsError, "immutable tag"):
			self.promote()
		self.assertEqual(self.written(), [])

	def test_newer_release_keeps_latest_in_place(self):
		self.assertFalse(self.promote(extra_listing=["1.9.0"]))
		self.assertEqual(self.written(), ["1.8.0-build.5", "1.8.0"])
		self.assertEqual(self.tags["latest"], OTHER)

	def test_unreleased_version_is_held_before_any_write(self):
		del self.tags["1.8.0"]
		with self.assertRaisesRegex(ReleaseTagsError, "held"):
			self.promote()
		self.assertEqual(self.written(), [])

	def test_source_must_belong_to_the_generation_and_match_the_digest(self):
		with self.assertRaises(ReleaseTagsError):
			self.promote(source="candidate-1.8.0-build.6")
		self.tags[self.SOURCE_TAG] = OTHER
		with self.assertRaisesRegex(ReleaseTagsError, "no longer references"):
			self.promote()
		self.assertEqual(self.written(), [])


class PushImageTest(unittest.TestCase):
	def environment(self, root: Path) -> dict[str, str]:
		return {"IMAGE_NAME": IMAGE, "IMAGE_TAG": "1.8.0-amd64", "EXPECTED_IMAGE_ID": INDEX, "DIGEST_FILE": str(root / "digests" / "amd64")}

	def run_push(self, current: str, calls: list[list[str]], root: Path) -> None:
		def fake_docker(arguments, **_):
			calls.append(arguments)
			return current if arguments[0] == "image" else f"1.8.0-amd64: digest: {AMD} size: 1"

		with patch.dict(os.environ, self.environment(root)), patch.object(release_tags, "docker_command", fake_docker):
			release_tags.run_push_image()

	def test_push_records_the_digest_the_push_reported(self):
		with tempfile.TemporaryDirectory(prefix="push-image-test-") as directory:
			calls: list[list[str]] = []
			self.run_push(INDEX, calls, Path(directory))
			self.assertEqual((Path(directory) / "digests" / "amd64").read_text(encoding="utf-8"), AMD)
			self.assertEqual([call[0] for call in calls], ["image", "push"])

	def test_moved_tag_is_refused_before_the_push(self):
		with tempfile.TemporaryDirectory(prefix="push-image-test-") as directory:
			calls: list[list[str]] = []
			with self.assertRaisesRegex(ReleaseTagsError, "expected the scanned image"):
				self.run_push(OTHER, calls, Path(directory))
			self.assertEqual([call[0] for call in calls], ["image"])
			self.assertFalse((Path(directory) / "digests" / "amd64").exists())

	def test_expected_id_must_be_an_image_id(self):
		with tempfile.TemporaryDirectory(prefix="push-image-test-") as directory:
			environment = {**self.environment(Path(directory)), "EXPECTED_IMAGE_ID": "latest"}
			with patch.dict(os.environ, environment), self.assertRaisesRegex(ReleaseTagsError, "not an image ID"):
				release_tags.run_push_image()


if __name__ == "__main__":
	unittest.main()
