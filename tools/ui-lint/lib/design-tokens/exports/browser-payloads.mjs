//
// tools/ui-lint/lib/design-tokens/exports/browser-payloads.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import { buildSerializableTokenPayload } from './serializable.mjs';

export function buildBrowserTokenPayload(snapshot, options = {}) {
    return buildSerializableTokenPayload(snapshot, options);
}