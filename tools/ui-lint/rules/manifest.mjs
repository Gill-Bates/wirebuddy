//
// tools/ui-lint/rules/manifest.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

export const RULE_MANIFEST = [
    { id: 'click-targets', path: './accessibility/click-targets.mjs' },
    { id: 'control-contracts', path: './accessibility/control-contracts.mjs' },
    { id: 'focus-indicators', path: './accessibility/focus-indicators.mjs' },
    { id: 'form-switch-spacing', path: './layout/form-switch-spacing.mjs' },
    { id: 'horizontal-overflow', path: './layout/overflow.mjs' },
    { id: 'settings-logs-layout', path: './layout/settings-logs-layout.mjs' },
    { id: 'scroll-traps', path: './mobile/scroll-traps.mjs' },
    { id: 'changelog-details', path: './component/changelog-details.mjs' },
    { id: 'dashboard-light-surfaces', path: './component/dashboard-light-surfaces.mjs' },
];
