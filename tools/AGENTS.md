<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-12-22 -->
# tools

## Purpose

Developer tooling outside the WireBuddy application runtime: two Python helpers and two standalone Node projects that lint the app CSS (`stylelint/`) and audit the running frontend (`ui-lint/`).

## Key Files

| File | Purpose |
|---|---|
| `ci-seed-admin.py` | Creates a ready-to-use admin in a **fresh** database so a local UI audit can log in. Run it *before* the server starts: a pre-existing user makes `ensure_default_admin()` a no-op, which is what keeps the first-boot bootstrap gate closed. Refuses, before any write, to run against a database that already has any user (active or not) or a mismatched secret key. Local audit helper only |
| `private_wheels.py` | Ties the private `gillbates-*` wheels to `uv.lock` for the wheel artifact and the image build (`docker/Dockerfile.wheels`, `docker/Dockerfile`); the file is identical in every repository that uses those wheels. Commands are described in its module docstring |

The `host-updater/` directory holds the host-side digest updater for enrolled hosts (script, systemd units, enrolment example); documented in `docs/getting-started/host-updater.md`, tested by `tests/test_host_updater.py` with a faked container engine.

## Subdirectories

| Directory | Purpose |
|---|---|
| `stylelint/` | Standalone Node project (`package.json`, `stylelint.config.mjs`, extends `stylelint-config-standard`): `npm install && npm run lint` (or `lint:fix`) inside it lints `app/static/css/**/*.css`. Blocking `stylelint` job in `ci.yml` |
| `ui-lint/` | Playwright-based UI lint tool: `run-ui-lint.mjs` entry point, `lib/` runtime modules, `rules/` lint rules, `tests/` Playwright specs (see `ui-lint/AGENTS.md`) |

## For AI Agents

### Working In This Directory

- Node tools here are standalone projects with their own `package.json` and `node_modules`; they are not imported by the FastAPI app under `app/`.
- Never descend into or edit `node_modules/`.
- The Python helpers follow the Python rules of the root `AGENTS.md` (tabs, header block) and use the standard library only where possible. `pyproject.toml` relaxes `T20` for `tools/*.py`, so printing to stdout is expected here — that is their interface.
- `ci-seed-admin.py` imports from `app/`, so it inserts the repo root on `sys.path` (`tools/` is not a package). It takes the password from an environment variable, never an argument, so it does not appear in the process list.

### Testing Requirements

- Each Node tool documents its own test command; see `ui-lint/AGENTS.md`. Python tests live in `/opt/wirebuddy/tests`, not here.
- The Python helpers are covered by `ruff check .`; `ci-seed-admin.py` runs only locally (also through `tests/e2e/run_server.py`). `private_wheels.py` is tested by `tests/test_private_wheels.py`; `ci-seed-admin.py` has no unit tests.
- Preferred: the isolated runner `tests/e2e/ui_lint_isolated.mjs` does all of the following in one command (see `tests/e2e/AGENTS.md`). Manual equivalent for a full UI audit:

  ```bash
  export WIREBUDDY_SECRET_KEY="$(python -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
  export WIREBUDDY_DATA_DIR=/tmp/wb-audit UI_LINT_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(16))')"
  mkdir -p "$WIREBUDDY_DATA_DIR"
  python tools/ci-seed-admin.py --gui-port 8099   # before starting the server
  python -m app.server &                          # reads the port from the settings table
  UI_LINT_BASE_URL=http://127.0.0.1:8099 UI_LINT_USERNAME=admin \
    UI_LINT_OUTPUT_DIR=/tmp/ui-audit-out npm --prefix tools/ui-lint run audit
  ```

  `app.server` honours no `HOST`/`PORT` environment variables; the listener comes from the `settings` table, which is why the port is passed to the seeding step.

### Common Patterns

- Add a new Node tool as a sibling directory with its own `package.json`; keep it independent of `app/`.
- Keep CI-only Python helpers here rather than inlining them into workflow steps: a file can be linted, read in review and run locally.

## Dependencies

### Internal

- `app/` (the frontend under test is served by the WireBuddy app at runtime; `ci-seed-admin.py` does import `app.db` and `app.utils.config`)
- `ci-seed-admin.py` is run locally only

### External

- Node.js (ES modules), Playwright; Python 3.14 standard library for the Python helpers

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
