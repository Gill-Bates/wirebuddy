<!-- Generated: 2026-09-21 | Updated: 2026-12-22 -->

# WireBuddy

**License:** WireBuddy is MPL-2.0 (`LICENSE`); the private `gillbates-*` packages are proprietary and ship only compiled.

## Purpose
WireBuddy is a self-hosted WireGuard management platform ("Use WireGuard with ease!"). It is a FastAPI application (Python 3.14, MPL-2.0) with a server-rendered Bootstrap 5 UI. It manages multiple WireGuard interfaces and peers, provides an integrated Unbound DNS ad-blocker (blocklists, DoT, DNSSEC, query log), multi-node clustering, a built-in time-series DB for traffic metrics, GeoIP/ASN analysis, HTTPS/Let's Encrypt handling, and multi-user auth (roles, passkeys, TOTP). It ships as a Docker image (linux/amd64, linux/arm64).

## Key Files
| File | Description |
|------|-------------|
| `pyproject.toml` | Single source of truth for the release version and the declared Python dependencies (runtime + `dev`/`docs` dependency groups); `uv.lock` pins the resolved set. CI runs `uv lock --check` and the tests and the image install the hash-checked `uv export --frozen` of the public dependencies (`--require-hashes --only-binary :all: --no-deps`), then the private wheels as files, then `pip check`. It pins eleven private `gillbates-*` packages (`auth-toolkit`, `country-flags`, `geoip`, `github-release-checker`, `logging`, `public-ip`, `shutdown-handler`, `smtp-client` (required by `auth-toolkit`), `speedtest`, `sqlite-toolkit`, `tsdb-sqlite`) by git tag from `Gill-Bates/python-libraries`; they are built once per CI run and architecture as stripped wheels (job `wheels` in `ci.yml`, `docker/Dockerfile.wheels`, built from the `uv.lock` commits, tied to the lock by `tools/private_wheels.py` (identical to the shared copy except that `ruff format` re-indented it with tabs), token `RELEASE_TOKEN` as BuildKit secret `python_libraries_token`), the `check` and `layout` jobs install exactly those wheels, and the image build takes the same wheels as named build context `wheels` (no git, no token, no rebuild); local dev: `uv sync` with git credentials such as `gh auth setup-git` |
| `uv.lock` | uv lock file of the Python dependencies (runtime, `dev`, `docs`); regenerate with `uv lock` (needs git access to the private `gillbates-*` repository), CI fails on a stale lock (`uv lock --check`). Never edit by hand |
| `package.json`, `package-lock.json` | Repository-local Playwright install for the browser regression suite `tests/layout/` (exact pins, `npm ci`) and the scripts `test:layout` and `test:js`; nothing here is shipped, `node_modules/` is git-ignored |
| `.gitattributes` | Forces LF line endings for `*.sh`, `*.py`, `*.yml`, `*.yaml`, `*.js`, `*.css` and `*.html` |
| `.prettierignore` | Paths a formatter must not touch: Jinja2 templates (`app/templates/`), pre-minified `app/static/vendor/` and the generated `site/` |
| `.env-example` | Template for the git-ignored `.env` that Docker Compose reads (`cp .env-example .env`) |
| `zensical.toml` | Zensical config of the documentation site built from `docs/` (see `docs/AGENTS.md`) |
| `.dockerignore` | Keeps local state, caches and `.git/` out of the image build context; the Dockerfile's `COPY app ./app` relies on it |
| `setup.conf` | Personal dev/deploy cheat sheet (venv setup, dev server, docker buildx). Tracked in git on purpose; never add it to `.gitignore`. May contain secrets/credentials: never copy its values into docs, commits or output |
| `.trivyignore` | Trivy exceptions for all three scans: source secrets (`ci.yml`), image (`docker-build.yml`) and docs dependencies (`docs-build.yml`); each entry is `<ID> exp:YYYY-MM-DD` with a reason above it, and a malformed entry fails the verdict (file kept even when empty) |
| `Caddyfile` | Example Caddy reverse proxy for a deployment behind `localhost:8000`; its `request_body max_size` matches the 1 GiB restore limit. `docs/getting-started/installation.md` reproduces it, so change both together |
| `CHANGELOG.md` | Release notes; update for user-visible changes |
| `README.md` | Public project overview and feature list |
| `LICENSE` | MPL-2.0 |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `app/` | The application: API, DB layer, DNS, node sync, scheduled tasks, UI assets (see `app/AGENTS.md`) |
| `docker/` | Dockerfile, entrypoint and compose files (see `docker/AGENTS.md`) |
| `docs/` | User/developer documentation site sources (see `docs/AGENTS.md`) |
| `tests/` | pytest suite for the backend, the `tests/layout/` Playwright regression suite (runs in CI) and the `tests/e2e/` browser drivers (see `tests/AGENTS.md`) |
| `tools/` | Developer tooling: the Playwright-based UI linter, a standalone Stylelint setup for the CSS, plus the helper `ci-seed-admin.py` (local audit seeding) (see `tools/AGENTS.md`) |
| `.github/` | CI workflows (PR gate, release, docs), their tested helper scripts, actionlint/zizmor config and README images (see `.github/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Python files are indented with **tabs** and start with the standard header block (file path, copyright, `# SPDX-License-Identifier: MPL-2.0`); keep that style. `ruff format` (`indent-style = "tab"`, line length 160, double quotes) produces exactly this layout and the tree is formatted with it; never re-indent with spaces.
- Linux only (amd64, arm64), CPython 3.14, SQLite >= 3.46.1 (the library of the digest-pinned `python:3.14-slim` image); code does not use newer SQL features without a runtime check and keeps no path for older SQLite.
- Persistent data lives in `data/` (SQLite + TSDB, git-ignored). Never commit `*.db`, `*.mmdb`, `.env` or `BUILD_INFO`.
- Backup/restore (format v3) includes schema **and** configuration (+ optional TSDB metrics); an empty restore is a bug.
- Do not add Claude co-author / "Generated with Claude Code" attribution to commits or PR descriptions.
- WireBuddy is run in Docker; for a local start inside the venv use `python -m app.server` (see `setup.conf`), which requires an exported `WIREBUDDY_SECRET_KEY` (a `.env` file is not loaded).

### Testing Requirements
- Setup: `uv sync` creates `.venv` with the `dev` group; run tools through `uv run` or the activated venv. Backend: `pytest` from the repo root (tests in `tests/`). Gated on every PR by `.github/workflows/ci.yml`.
- Lint: `ruff check .`; format: `ruff format .`, checked by `ruff format --check .` in CI. The **full** configured rule set gates every PR and the tree is at zero findings. Deliberate exemptions live in `pyproject.toml` with the reasoning beside each one; narrower cases carry a per-line `# noqa` naming the reason. Fix rather than exempt, and if a rule genuinely does not apply, annotate the line instead of widening the ignore list.
- Browser JavaScript (`app/static/js/`): `npm run test:js` (`node --test "tests/js/*.test.mjs"`, Node built-ins only, no `npm ci`); gated on every push and PR by the `manifest` job of `ci.yml`.
- Container: the PR checks of `docker/` are listed in `docker/AGENTS.md`; they gate in `ci.yml` because `docker-build.yml` builds the image only from a version tag.
- Frontend/UI (preferred): browser checks run against an isolated throwaway instance with the central toolset, `PLAYWRIGHT_DIR=/opt/ux-test-tools PYTHON=.venv/bin/python node tests/e2e/<driver>.mjs <artifact-dir>` (`ui_lint_isolated.mjs`, `live_resize.mjs`, `ios_viewport_audit.mjs`; `PLAYWRIGHT_BROWSER`/`COLOR_SCHEME` select the matrix cell). See `tests/e2e/AGENTS.md`. Drivers are not part of `pytest`.
- Frontend/UI (manual): the Playwright audit in `tools/ui-lint/` needs a running instance and `UI_LINT_USERNAME`/`UI_LINT_PASSWORD` from the environment (`run-ui-lint.mjs` aborts if either is unset; never hard-code them); commands and the `UI_LINT_*` list are in `tools/ui-lint/AGENTS.md`. On a fresh database seed the account first with `tools/ci-seed-admin.py`, or the first-boot bootstrap gate leaves every view unreachable — `tools/AGENTS.md` has the full recipe. The `tools/ui-lint` audit and the `tests/e2e` drivers run only locally.
- Frontend/UI (regression suite): `tests/layout/` is the Playwright suite that CI runs (job `layout` in `ci.yml`, see `tests/layout/AGENTS.md`). Setup `npm ci && npx playwright install chromium webkit firefox`; PR profile `node tests/layout/run.mjs --profile quick --browsers chromium,webkit`; full matrix `--profile full --browsers chromium,webkit,firefox`; self-test `node tests/layout/run.mjs --self-test`. `WIREBUDDY_LAYOUT_WORKERS` sets the worker count (CI: 2). Pull requests from forks have no `RELEASE_TOKEN`, so the job cannot install the private `gillbates-*` packages there; `pull_request_target` is deliberately not used.

### Common Patterns
- FastAPI routers in `app/api/`, data access in `app/db/sqlite_*.py`, cross-cutting helpers in `app/utils/`, background jobs in `app/tasks/`.
- Jinja2 templates in `app/templates/`, static assets (CSS design system, vanilla JS) in `app/static/`.

## Dependencies

### Internal
- `app/` is the only runtime package; `docker/` packages it, `tests/` and `tools/` verify it.

### External
- FastAPI + uvicorn, SQLite, Unbound, WireGuard tools, MaxMind GeoLite2, Bootstrap 5, Leaflet, Playwright (`tools/ui-lint/` and the `tests/e2e/` drivers only).

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->

## Build and release artifacts

Use the `ci-pipelines` release and Trivy gate rules for pipeline changes. Build each release
image once per target platform. Smoke-test and scan that image in the local Docker store, verify
its image ID before pushing, and build the multi-arch index from the platform digests returned by
the pushes. Attach attestations to the published digest. Use the scanner supplied by a reviewed,
SHA-pinned Trivy action, or a release CLI verified by checksum or signature. Retain the full
vulnerability report before filtering the blocking verdict. There is no scheduled scan.

Use the `python` compiled-distributions, `docker`, and `ci-pipelines` rules for `gillbates-*`.
Build the stripped Cython wheels once per run, source revision, target platform and Python ABI.
Use the locked source commit or an explicitly pinned commit for the build. Release tags name the
versions. Before export, check the expected names and versions, the wheel content allowlist,
and native ELF modules without `.symtab`, `.debug_*` or `.zdebug_*` sections. Use the producer
repository's versioned wheel and installed-tree checker. Where a local copy is still needed,
generate it from the shared source and check it for drift. Tests and the image build reuse the
same artifact for their variant and verify the exact file set and SHA-256 hashes.
Pass wheels as a named build context and scope Git credentials to the wheel builder as a BuildKit
secret. Keep private implementation sources out of all shipped layers. Check the installed
packages and native imports in the finished image on each shipped platform. Align the builder
and runtime base by digest. Use the same locked public runtime dependencies and install them
from hash-checked wheels in tests and the image.

Runner labels are concrete OS-version labels, never `-latest`: `ubuntu-26.04` for x64 and `ubuntu-26.04-arm` for arm64, the same Ubuntu version on both. Use the newest stable label of GitHub's runner table and re-check it with each pipeline change. Changing the version means changing the workflows, the tests and scripts that mirror the label, and this bullet together.

**Current implementation**

`ci.yml` exports `wheels-<arch>` and both `check` and `layout` use `wheels-amd64`.
`docker-build.yml` consumes the matching architecture artifact, checks the installed tree and
pushes with `release_tags.py push-image`, which re-checks the recorded image ID before the push and records the platform digest from the push output; `attest` attests the published index digest before the release is created. The artifact (`wheels/`, `checker/`, `SHA256SUMS`) is verified on the runner with `tools/private_wheels.py verify` before use; the image build gets only `wheels/`. The wheel builder and the image share one digest-pinned Python base. The tree and import checks run on the recorded image ID. Trivy runs the scanner of the SHA-pinned action (v0.36.0, scanner v0.70.0; no `version` input) or, for the source scan, the CLI release v0.70.0 installed by `.github/scripts/install_trivy.py` with a verified SHA-256. Every scan writes the complete report (`TRIVY_IGNOREFILE: /dev/null`, no severity, ignore-unfixed or exit-code filter) and uploads it. `.github/scripts/trivy_report.py` derives the verdict: fixable CRITICAL/HIGH block, unfixed ones are counted only, and strict `<ID> exp:YYYY-MM-DD` entries of `.trivyignore` apply until they expire and are counted.
