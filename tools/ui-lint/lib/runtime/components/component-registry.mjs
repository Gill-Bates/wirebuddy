//
// tools/ui-lint/lib/runtime/components/component-registry.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

const captureComponents = new Map();

export function registerCaptureComponent(component) {
    if (!component?.selector || !component?.type) {
        throw new Error('Component registration requires selector and type');
    }

    captureComponents.set(component.type, { ...component });
}
