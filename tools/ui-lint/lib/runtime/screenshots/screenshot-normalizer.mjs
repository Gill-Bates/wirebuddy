//
// tools/ui-lint/lib/runtime/screenshots/screenshot-normalizer.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import fs from 'node:fs';

export function sanitize(name) {
    return String(name || '').toLowerCase().replace(/[^a-z0-9-_]+/g, '_');
}

export function ensureDir(dirPath) {
    fs.mkdirSync(dirPath, { recursive: true });
}
