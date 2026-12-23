<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-12-22 -->
# visual

## Purpose

SSIM (structural similarity) image comparison via `ssim.js`.

## Key Files

| File | Description |
|---|---|
| `ssim.mjs` | `computeSSIM` on PNG data; returns `ssim: null` with an `error` for differing dimensions or a failed load |

## For AI Agents

### Testing Requirements

- No dedicated spec under `tests/`; it is exercised indirectly through `run-ui-lint.mjs` (via the `orchestration/audit-runner.mjs` facade). Verify with a real audit run against a running WireBuddy (`npm run audit`, needs `UI_LINT_USERNAME`/`UI_LINT_PASSWORD`).

## Dependencies

### Internal

- `../orchestration/audit-runner.mjs`

### External

- `pngjs`, `ssim.js`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
