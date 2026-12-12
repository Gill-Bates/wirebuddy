#!/usr/bin/env python3
#
# .github/scripts/test_rebuild_from_scan.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import json
import tempfile
import unittest
from pathlib import Path

from rebuild_from_scan import remediation_key
from trivy_report import ScanError


class ScanRemediationTest(unittest.TestCase):
	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.root = Path(self.temp.name)
		self.matrix = {"include": [{"arch": arch, "digest": f"sha256:{n * 64}"} for arch, n in (("amd64", "a"), ("arm64", "b"))]}
		for entry in self.matrix["include"]:
			report = {"SchemaVersion": 2, "ArtifactName": entry["digest"], "Results": []}
			for cls in ("os-pkgs", "lang-pkgs"):
				report["Results"].append({"Class": cls, "Packages": [{"Name": "test"}], "Vulnerabilities": []})
			(self.root / f"trivy-{entry['arch']}.json").write_text(json.dumps(report))

	def test_clean_evidence_does_not_request_a_build(self):
		self.assertIsNone(remediation_key(self.matrix, self.root))

	def test_same_findings_have_one_identity_and_new_fix_changes_it(self):
		path = self.root / "trivy-amd64.json"
		report = json.loads(path.read_text())
		report["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "CVE-test", "PkgName": "test", "Severity": "HIGH", "FixedVersion": "2"}]
		path.write_text(json.dumps(report))
		key = remediation_key(self.matrix, self.root)
		self.assertIsNotNone(key)
		self.assertEqual(key, remediation_key(self.matrix, self.root))
		report["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "3"
		path.write_text(json.dumps(report))
		self.assertNotEqual(key, remediation_key(self.matrix, self.root))

	def test_incomplete_or_foreign_evidence_cannot_request_a_build(self):
		with self.assertRaises(ValueError):
			remediation_key({"include": self.matrix["include"][:1]}, self.root)
		self.matrix["include"][0]["digest"] = "sha256:foreign"
		with self.assertRaises(ScanError):
			remediation_key(self.matrix, self.root)
