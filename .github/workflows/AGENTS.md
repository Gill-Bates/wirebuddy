<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-11-22 -->
# workflows

## Purpose
GitHub Actions pipelines. `ci.yml` is the push and PR gate (ruff, pytest, container checks, manifest invariants, workflow lint, source secret scan). `docker-build.yml` builds, smoke-tests, scans and publishes the multi-arch Docker image (candidate, verify, promote) and creates the GitHub release on version tags. `security.yml` rescans the stable image `latest` serves weekly. `docs-build.yml` builds the Zensical site, checks links, scans the resolved docs environment and deploys to GitHub Pages.

## Key Files
| File | Description |
|------|-------------|
| `ci.yml` | Push and pull request CI includes a blocking `Dependency gate` aggregate; the gate checks every required job and validates a layout skip against the successful change detector output. The release workflow calls this same CI gate. |
| `docker-build.yml` | "03 · Build & Push Docker Image", triggered by `v*` tags and manual dispatch (which must run from a tag). Jobs: `meta` (validate secrets, derive version/tag/build date from `pyproject.toml`, require the tag to be an ancestor of `main`, resolve the rolling toolchain once, declare the build matrix once via `release_tags.py matrix`, `is_newest` hint via `release_tags.py newest`), `ci` (the gate, after `meta`), `build` per matrix arch (buildx with the BuildKit secret `python_libraries_token`, smoke test master and node mode, record toolchain versions, Trivy CRITICAL/HIGH with `.trivyignore` and `list-all-pkgs` plus `trivy_report.py` coverage proof and `--expect-ref` on the scanned image, push `<version>-<arch>` and record the digest from the push output), `create-manifest` (`toolchain_parity.py` gate, then `candidate-<version>-<run_id>-<run_attempt>` index from the digests, read back and verified), `promote` (re-verifies the candidate, lists Docker Hub again and decides `is_newest` on that fresh listing, sets the version tag and, for the newest stable release only, `latest`, each read back), `cleanup-arch-tags` (`if: always()` after `meta` succeeded: deletes the fragment tags, the candidate only after a successful promote), `cleanup-dockerhub-tags` (gated on promote's `is_newest`; lists again and refuses to delete when a newer release appeared), `create-release` (`release_notes.py`, then `release_publish.cjs`: draft, Trivy reports as assets, verify names, state, size and SHA-256 (API digest or downloaded bytes) before and after publishing, publish with GitHub `make_latest` following `promote`'s `latest_moved`; on a rerun a published release whose notes differ gets this run's body and reports, swapped in under staging names, so it always names the image `:<version>` serves). Every credential job (`meta`, `build`, `create-manifest`, `promote`, both cleanups, `create-release`) references `environment: release`; the release is created with the default `GITHUB_TOKEN`, and `create-release` is the only job with `contents: write`. Build artifacts keep 30 days so reruns find them. All actions SHA-pinned; the Trivy binary is the one the pinned action ships, no `version: latest` |
| `security.yml` | "02 · Security rescan", weekly cron and manual dispatch, read-only (`contents: read`). `resolve` finds the highest published stable version tag, or `latest` itself when a newest prerelease has pruned every stable version tag (`release_tags.py stable-latest`, unauthenticated full listing) and its index and per-platform digests (`release_tags.py resolve`, platform set must equal `EXPECTED_PLATFORMS`, a second list kept equal to the build matrix on purpose); `scan` runs Trivy per platform digest with the release-gate policy and `.trivyignore` from the default branch, verdict via `trivy_report.py` with `--expect-ref` on the platform digest; `report-failure` (the only job with `issues: write`) opens or updates one tracking issue via `failure_issue.py` |
| `docs-build.yml` | "04 · Deploy Documentation", triggered by changes to `docs/**`, `zensical.toml`, `CHANGELOG.md`, `LICENSE`, `pyproject.toml`, `tools/pyproject-deps.py`, `.trivyignore`, `.github/scripts/**`, the workflow itself, a successful tag-push `workflow_run` of "03 · Build & Push Docker Image", weekly cron and manual dispatch. `build` installs the `docs` extra, freezes it as `requirements.txt` artifact, copies CHANGELOG/LICENSE into docs, runs `zensical build --config-file zensical.toml --strict --clean`, checks links with lychee; `security-scan` runs Trivy (`scanners: vuln`) on the frozen file with coverage proof; `deploy` needs both and deploys to Pages from `main` (job concurrency `pages`, never cancelled); `report-failure` opens one tracking issue for a failed scheduled run |

## For AI Agents

### Working In This Directory
- Every workflow starts with a header comment and a `run-name`; every job starts with checkout (`persist-credentials: false`), `setup-python` 3.14 and `python3 .github/scripts/ci_job_setup.py` (agent banner, `TMPDIR`/`TMP`/`TEMP` on `RUNNER_TEMP`).
- No `${{ }}` inside a `run:` body: pass values through `env:`. Logic with branches or parsing belongs in `.github/scripts/` with tests, not inline.
- Third-party actions are pinned to a full commit SHA with a version comment. Never invent a SHA; take it from the publisher's release.
- Version comes from `pyproject.toml` (read with `tomllib`), not a standalone file; keep that in sync with the Dockerfile.
- Release pipeline is serialized (`concurrency: docker-release`, no cancel); do not change that.
- `layout` runs the Playwright suite on relevant UI changes. Its failures block the aggregate gate; a skip is accepted only when the successful `changes` job reports `ui=false`. The change detector fails open on unknown comparisons, causing layout to run. Keep `PREFIXES` in `ui_changes.py` aligned with changes that can affect the real app UI.
- Docs builds use `--strict`: a broken link or anchor fails CI.
- Runner images are **named** (`ubuntu-26.04`, `ubuntu-26.04-arm`), never `ubuntu-latest`. `ubuntu-24.04-arm` is the documented fallback if the arm64 job hits capacity problems. `.github/actionlint.yaml` declares the 26.04 labels for actionlint.
- `is_newest` (no newer release of any kind, prereleases included) is the guard that stops an older tag's re-run from moving `latest` or pruning newer releases. Both are irreversible on Docker Hub; do not weaken it. `promote` and `cleanup-dockerhub-tags` each decide it again on a fresh complete listing (`release_tags.py`); the `meta` value is only a hint. The listing fails closed on any status other than a first-page 404.
- A rerun republishes its own version tag onto the newly verified candidate (the build date changes the digest). This deliberately differs from the sibling projects, which keep the version tag immutable. `create-release` therefore updates an already published release whose notes differ, so its index digest, rollback target and Trivy reports match the republished image.
- `security.yml`'s `EXPECTED_PLATFORMS` must equal the build matrix in `docker-build.yml`'s `meta` job and `ARCHES` in `release_tags.py`; pinned by `.github/scripts/test_workflow_contracts.py`.
- The rolling build inputs (`PYTHON_BASE`, `WIREGUARD_TOOLS_REF`, `APT_CACHE_DATE`) are resolved once in `meta` and passed to both architectures; the parity gate (`toolchain_parity.py`) in `create-manifest` detects a drift, a missing architecture or an empty field.
- The Trivy vulnerability gates (image, rescan, docs dependencies) block on CRITICAL/HIGH with `ignore-unfixed` and `.trivyignore`; a scan that cannot be verified never counts as passed.
- `S607` stays enabled on purpose; the `.github/scripts` helpers resolve `git`/`gh`/`pwsh` with `shutil.which`.

### Testing Requirements
- Workflows cannot run locally; lint them with `actionlint` (reads `.github/actionlint.yaml`) and `zizmor --offline --no-progress .github/workflows`.
- The `unittest` run below includes `test_workflow_contracts.py`, which pins structural contracts no single run notices: platform lists, the version regex in both workflows, the exact set of write permissions, a read-only rescan, fragment cleanup reading its architectures from `meta`, no Trivy result defaulted to zero, the source-scan Trivy checksum, SHA pins with version comments, scan before push login, and the CI gate wiring of the release.
- The individual steps are reproducible (Python 3.14; the helper scripts use 3.14 syntax): `ruff check .`, `ruff format --check .`, `pytest`, `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`, `node --test .github/scripts/test_release_publish.cjs`, `npm run test:js`, `bash -n` and `shellcheck` on `docker/entrypoint.sh docker/healthcheck.sh`, `docker build --check -f docker/Dockerfile .`, `zensical build --config-file zensical.toml --strict --clean`.

### Common Patterns
- Minimal `permissions`, per-job `timeout-minutes`, `needs` chains between jobs, `set -euo pipefail` in shell steps.
- Cheap first: `meta` runs before the CI gate in the release.
- `!cancelled()` rather than `success()` where a *skipped* dependency must not suppress a downstream job (see `create-release`).

## Dependencies

### Internal
- `docker/Dockerfile`, `docker/entrypoint.sh`, `docker/healthcheck.sh`, `zensical.toml`, `pyproject.toml`, `.trivyignore`, `CHANGELOG.md`, `tools/pyproject-deps.py`, `.github/scripts/`, `.github/zizmor.yml`, `tests/`.

### External
- `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`, `actions/download-artifact`, `actions/github-script`, `docker/setup-buildx-action`, `docker/login-action`, Docker Hub, `aquasecurity/trivy-action`, Trivy release archives, `lycheeverse/lychee-action`, `actions/upload-pages-artifact`, `actions/deploy-pages`, GitHub Pages.

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
