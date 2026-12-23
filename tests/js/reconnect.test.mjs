//
// tests/js/reconnect.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../../app/static/js/reconnect.js', import.meta.url), 'utf8');

function createPage() {
    const listeners = { document: {}, window: {} };
    const timers = new Map();
    let nextTimer = 1;
    let pings = 0;
    const document = {
        visibilityState: 'visible',
        body: { classList: { add() {}, remove() {} } },
        getElementById: () => null,
        addEventListener: (type, fn) => { listeners.document[type] = fn; },
        removeEventListener() {},
    };
    const window = {
        location: { pathname: '/nodes', replace() {} },
        addEventListener: (type, fn) => { listeners.window[type] = fn; },
        removeEventListener() {},
        dispatchEvent() {},
    };
    const context = {
        window, document, console, performance,
        navigator: { onLine: true },
        AbortController,
        CustomEvent: class { constructor(type) { this.type = type; } },
        DOMException,
        Math,
        fetch: async () => {
            pings += 1;
            return { ok: false, status: 503 };
        },
        setTimeout: (fn) => { timers.set(nextTimer, fn); return nextTimer++; },
        clearTimeout: (id) => timers.delete(id),
    };
    vm.runInNewContext(source, context);
    const flush = () => new Promise((resolve) => setImmediate(resolve));
    return {
        window, document, listeners, timers, flush,
        pings: () => pings,
        setVisibility(state) {
            document.visibilityState = state;
            listeners.document.visibilitychange();
        },
    };
}

test('an active reconnect keeps probing after the tab was hidden and shown again', async () => {
    const page = createPage();
    page.window.WBReconnect.start();
    await page.flush();
    assert.equal(page.window.WBReconnect.isActive(), true);
    const afterStart = page.pings();
    assert.ok(afterStart >= 1);

    page.setVisibility('hidden');
    assert.equal(page.timers.size, 0, 'no probe stays scheduled while hidden');
    const hiddenPings = page.pings();

    page.setVisibility('visible');
    await page.flush();
    assert.ok(page.pings() > hiddenPings, 'returning to the tab probes the server again');
    assert.ok(page.timers.size >= 1, 'the probe loop continues after the return');
});
