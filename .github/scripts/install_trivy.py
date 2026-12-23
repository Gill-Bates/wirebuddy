#!/usr/bin/env python3
#
# .github/scripts/install_trivy.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Install one Trivy release after verifying the SHA-256 published for its Linux x64 archive."""

import argparse
import hashlib
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
URL = "https://github.com/aquasecurity/trivy/releases/download/v{v}/trivy_{v}_Linux-64bit.tar.gz"


class InstallError(Exception):
	"""The archive cannot be trusted or unpacked."""


def verify(archive: Path, expected: str) -> None:
	actual = hashlib.sha256(archive.read_bytes()).hexdigest()
	if actual != expected:
		raise InstallError(f"checksum mismatch: archive is {actual}, expected {expected}")


def install(archive: Path, expected: str, dest: Path) -> Path:
	"""Unpack only the trivy binary, and only from an archive that matches the checksum."""
	verify(archive, expected)
	dest.mkdir(parents=True, exist_ok=True)
	with tarfile.open(archive) as tar:
		try:
			member = tar.getmember("trivy")
		except KeyError as exc:
			raise InstallError("archive holds no trivy binary") from exc
		if not member.isfile():
			raise InstallError("trivy in the archive is not a regular file")
		data = tar.extractfile(member)
		if data is None:
			raise InstallError("trivy in the archive is unreadable")
		binary = dest / "trivy"
		binary.write_bytes(data.read())
	binary.chmod(0o755)
	return binary


def main(argv: list[str] | None = None) -> int:
	print_header(SCRIPT, (__doc__ or "").strip().splitlines()[0], __author__, HELP_URL)
	parser = argparse.ArgumentParser(description=(__doc__ or "").strip())
	parser.add_argument("--version", required=True)
	parser.add_argument("--sha256", required=True)
	parser.add_argument("--dest", type=Path, required=True)
	parser.add_argument("--archive", type=Path, help="Use this local archive instead of downloading")
	args = parser.parse_args(argv)
	try:
		if not VERSION_RE.match(args.version) or not SHA256_RE.match(args.sha256):
			raise InstallError("version or checksum has an invalid form")
		archive = args.archive
		if archive is None:
			archive = args.dest / "trivy.tar.gz"
			args.dest.mkdir(parents=True, exist_ok=True)
			with urllib.request.build_opener(urllib.request.HTTPSHandler).open(URL.format(v=args.version), timeout=120) as response:
				archive.write_bytes(response.read())
		binary = install(archive, args.sha256, args.dest)
	except (InstallError, OSError, tarfile.TarError) as exc:
		log("error", str(exc))
		return 1
	log("info", f"Installed {binary}")
	return 0


if __name__ == "__main__":
	sys.exit(main())
