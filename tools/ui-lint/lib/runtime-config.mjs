//
// tools/ui-lint/lib/runtime-config.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

export {
    RUNTIME_VERSION,
    RUNTIME_PROFILES,
    listRuntimeProfiles,
    resolveRuntimeProfile,
    whyWasThisProfileChosen,
    buildRunPaths,
    resetScreenshotDir,
    SCREENSHOT_DIR_MARKER,
    createRuntimeContext,
    getBaseContextOptions,
    getAuthenticatedContextOptions,
    getLoginFailureContextOptions,
} from './runtime-orchestration/index.mjs';
