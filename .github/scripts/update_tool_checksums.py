#!/usr/bin/env python3
#
# .github/scripts/update_tool_checksums.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Set the pinned sha256 of actionlint and Trivy in a workflow from the selected release.

The version is read from the workflow; the checksum comes from the checksums file of that
exact upstream release. Version and checksum stay a pair, and
`sha256sum --check` in CI remains the verification. An unknown release format leaves
the workflow untouched and exits 1 with the exact error.
"""

import argparse
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"
DEFAULT_WORKFLOW = SCRIPT.parent.parent / "workflows" / "ci.yml"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
FETCH_TIMEOUT_SECONDS = 30
MAX_CHECKSUM_BYTES = 1_000_000


@dataclass(frozen=True)
class Tool:
	"""One checksum-pinned release archive; templates take the version as {version}."""

	name: str
	version_variable: str
	checksum_variable: str
	checksums_url: str
	archive: str


TOOLS = (
	Tool(
		"actionlint",
		"ACTIONLINT_VERSION",
		"ACTIONLINT_SHA256",
		"https://github.com/rhysd/actionlint/releases/download/v{version}/actionlint_{version}_checksums.txt",
		"actionlint_{version}_linux_amd64.tar.gz",
	),
	Tool(
		"trivy",
		"TRIVY_VERSION",
		"TRIVY_SHA256",
		"https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_checksums.txt",
		"trivy_{version}_Linux-64bit.tar.gz",
	),
)


class HeldError(Exception):
	"""The update cannot be completed and is held with this message."""


def pinned_value(text: str, variable: str) -> str:
	"""Return the single quoted or bare value of `variable: value` in the workflow."""
	matches = re.findall(rf"^\s*{variable}:\s*[\"']?([^\"'\s#]+)[\"']?\s*$", text, flags=re.MULTILINE)
	if len(matches) != 1:
		raise HeldError(f"expected exactly one {variable} in the workflow, found {len(matches)}")
	return matches[0]


def checksum_for(checksums: str, archive: str) -> str:
	"""Return the sha256 of `archive` from a `<sha256>  <file>` list, or raise HeldError."""
	found = []
	for line in checksums.splitlines():
		parts = line.split()
		if len(parts) == 2 and parts[1].lstrip("*") == archive:
			found.append(parts[0].lower())
	if len(found) != 1:
		raise HeldError(f"checksums file has {len(found)} entries for {archive}, expected exactly one")
	if not SHA256_RE.fullmatch(found[0]):
		raise HeldError(f"entry for {archive} is not a sha256 digest: {found[0]!r}")
	return found[0]


def fetch(url: str) -> str:
	if not url.startswith("https://"):
		raise HeldError(f"refusing a non-https checksums URL: {url}")
	try:
		with urllib.request.build_opener(urllib.request.HTTPSHandler).open(url, timeout=FETCH_TIMEOUT_SECONDS) as response:
			data = response.read(MAX_CHECKSUM_BYTES + 1)
	except (urllib.error.URLError, TimeoutError) as error:
		raise HeldError(f"cannot download {url}: {error}") from error
	if len(data) > MAX_CHECKSUM_BYTES:
		raise HeldError(f"checksums file at {url} exceeds {MAX_CHECKSUM_BYTES} bytes")
	try:
		return data.decode("utf-8")
	except UnicodeDecodeError as error:
		raise HeldError(f"checksums file at {url} is not UTF-8: {error}") from error


def update_text(text: str, tool: Tool, checksums: str) -> str:
	"""Return the workflow text with the checksum of the pinned version applied."""
	version = pinned_value(text, tool.version_variable)
	if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
		raise HeldError(f"{tool.version_variable} is not a plain X.Y.Z version: {version!r}")
	digest = checksum_for(checksums, tool.archive.format(version=version))
	pinned_value(text, tool.checksum_variable)
	return re.sub(
		rf"^(\s*{tool.checksum_variable}:\s*)\S+(\s*)$",
		rf"\g<1>{digest}\g<2>",
		text,
		flags=re.MULTILINE,
	)


def main() -> int:
	print_header(SCRIPT, "Update pinned tool checksums of a workflow", __author__, HELP_URL)
	parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
	parser.add_argument("--workflow", type=Path, default=DEFAULT_WORKFLOW)
	parser.add_argument("--tool", choices=[tool.name for tool in TOOLS], action="append")
	parser.add_argument("--check", action="store_true", help="report a stale checksum without writing")
	args = parser.parse_args()

	selected = [tool for tool in TOOLS if not args.tool or tool.name in args.tool]
	original = args.workflow.read_text(encoding="utf-8")
	text = original
	try:
		for tool in selected:
			version = pinned_value(text, tool.version_variable)
			text = update_text(text, tool, fetch(tool.checksums_url.format(version=version)))
			log("info", f"{tool.name} {version}: checksum verified against the upstream release")
	except HeldError as error:
		log("error", f"update held, workflow unchanged: {error}")
		return 1
	if text == original:
		log("info", "checksums already match the pinned versions")
		return 0
	if args.check:
		log("error", "a pinned checksum does not match its version")
		return 1
	args.workflow.write_text(text, encoding="utf-8")
	log("info", f"updated {args.workflow}")
	return 0


if __name__ == "__main__":
	sys.exit(main())
