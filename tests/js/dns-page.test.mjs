//
// tests/js/dns-page.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../../app/static/js/dns-page.js', import.meta.url), 'utf8');
// dns-page.js is one large IIFE; run the two functions under test in a stubbed scope.
function extractFunction(name) {
    const start = source.indexOf(`async function ${name}(`);
    assert.notEqual(start, -1, `${name} not found`);
    let depth = 0;
    for (let i = source.indexOf('{', start); i < source.length; i += 1) {
        if (source[i] === '{') depth += 1;
        if (source[i] === '}' && (depth -= 1) === 0) return source.slice(start, i + 1);
    }
    throw new Error('unbalanced function');
}
function scope({ isAdmin, status }) {
    const unavailable = [];
    const btn = { disabled: false, title: '', classList: { add() {}, remove() {} } };
    const textEl = { textContent: '', className: '' };
    const context = {
        isAdmin, _dnsUnavailable: false, console, wbToast() {},
        api: async (method, url) => (method === 'GET' ? status : { enabled: true, disabled_until: 0 }),
        getSelectedRangeHours: () => 1, getClientIpsQueryParam: () => '',
        fmtNum: String, WBFormat: { percent: String, number: String },
        resetStatCards() {}, updateAdblockerButton() {}, clearTrendCache() {},
        loadTopDomains: async () => {}, loadTrend: async () => {},
        updateDnsUnavailable: (value) => unavailable.push(value),
        bootstrap: { Dropdown: { getInstance: () => null } },
        document: { getElementById: (id) => (id === 'adblocker-btn' ? btn : textEl) },
    };
    const body = `let _adblockerUpdating = false; let _statsSeq = 0; ${extractFunction('loadStats')}; ${extractFunction('setAdblockerMode')};`
        + ' this.loadStats = loadStats; this.setAdblockerMode = setAdblockerMode;';
    vm.runInNewContext(body, context);
    return { context, btn, unavailable };
}
const down = { is_running: false, unavailable: true, reason: 'no unbound' };
const up = { is_running: true, unavailable: false };
test('non-admin users also see the DNS unavailable state', async () => {
    const { context, unavailable } = scope({ isAdmin: false, status: down });
    await context.loadStats();
    assert.deepEqual(unavailable, [true]);
});
test('a status poll does not re-enable the button while a mode change is pending', async () => {
    const { context, btn } = scope({ isAdmin: true, status: up });
    let release;
    context.api = (method, url) => (method === 'GET'
        ? Promise.resolve(up)
        : new Promise((resolve) => { release = () => resolve({ enabled: true, disabled_until: 0 }); }));
    const pending = context.setAdblockerMode('on');
    assert.equal(btn.disabled, true);
    await context.loadStats();
    assert.equal(btn.disabled, true);
    release();
    await pending;
    assert.equal(btn.disabled, false);
});
