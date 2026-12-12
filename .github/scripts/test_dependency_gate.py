#!/usr/bin/env python3
#
# .github/scripts/test_dependency_gate.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import unittest

from dependency_gate import REQUIRED_JOBS, rejected


def needs(layout: str) -> dict:
	result = {name: {"result": "success"} for name in REQUIRED_JOBS}
	result["layout"] = {"result": layout}
	return result


class DependencyGateTest(unittest.TestCase):
	def test_accepts_expected_layout_skip_only_for_successful_non_ui_change_detection(self):
		self.assertEqual(rejected(needs("skipped"), "false"), [])

	def test_requires_layout_success_for_ui_changes(self):
		self.assertEqual(rejected(needs("success"), "true"), [])
		self.assertTrue(rejected(needs("skipped"), "true"))
		self.assertTrue(rejected(needs("failure"), "true"))

	def test_requires_expected_skip_for_non_ui_changes(self):
		self.assertTrue(rejected(needs("success"), "false"))

	def test_every_required_job_must_succeed(self):
		for name in REQUIRED_JOBS:
			with self.subTest(name=name):
				broken = needs("skipped")
				broken[name] = {"result": "failure"}
				self.assertTrue(rejected(broken, "false"))

	def test_rejects_malformed_or_unknown_context(self):
		self.assertTrue(rejected(None, "false"))
		self.assertTrue(rejected(needs("skipped"), ""))


if __name__ == "__main__":
	unittest.main()
