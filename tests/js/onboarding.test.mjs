//
// tests/js/onboarding.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../../app/static/js/onboarding.js', import.meta.url), 'utf8');
function harness() {
    const timers = [];
    const listeners = {};
    const classes = new Set();
    let showCalls = 0;
    let hideCalls = 0;
    let disposeCalls = 0;
    const modalEl = {
        id: 'wbOnboardingModal',
        classList: { contains: (name) => classes.has(name), add: (name) => classes.add(name), remove: (name) => classes.delete(name) },
        addEventListener: (name, fn) => { listeners[name] = fn; },
        getAttribute: () => null, style: {},
    };
    const mount = { replaceChildren() {} };
    const document = {
        hidden: false,
        body: { classList: { add() {}, remove() {} }, childNodes: [] },
        getElementById: (id) => (id === 'wbOnboardingMount' ? mount : id === 'wbOnboardingModal' ? modalEl : null),
        querySelectorAll: () => [],
        addEventListener() {},
    };
    const bootstrap = {
        Modal: {
            getOrCreateInstance: () => ({ show() { showCalls += 1; }, hide() { hideCalls += 1; }, dispose() { disposeCalls += 1; } }),
            getInstance: () => ({ dispose() { disposeCalls += 1; } }),
        },
    };
    const context = {
        window: { addEventListener() {}, localStorage: null, sessionStorage: null },
        document, bootstrap, console,
        fetch: async () => ({ ok: true, headers: { get: () => 'text/html' }, text: async () => '' }),
        DOMParser: class { parseFromString() { return { body: { childNodes: [] } }; } },
        AbortController,
        setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
        clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    };
    vm.runInNewContext(source, context);
    async function flush() {
        for (let i = 0; i < 6; i += 1) await new Promise((resolve) => setImmediate(resolve));
    }
    async function runTimers() {
        const pending = timers.splice(0).filter((t) => t.fn);
        for (const t of pending) t.fn();
        await flush();
    }
    return { runTimers, classes, showCalls: () => showCalls, hideCalls: () => hideCalls, disposeCalls: () => disposeCalls };
}
test('the safety net retries when Bootstrap never displayed the modal', async () => {
    const h = harness();
    await h.runTimers(); // initial show (loads fragment, calls show())
    assert.equal(h.showCalls(), 1);
    await h.runTimers(); // safety net: modal has no "show" class, schedules a retry
    await h.runTimers(); // retry
    assert.equal(h.showCalls(), 2);
    assert.ok(h.disposeCalls() >= 1, 'the stuck instance is dropped so the retry can really show');
    assert.equal(h.hideCalls(), 0);
});
test('the safety net leaves a modal alone that is already visible', async () => {
    const h = harness();
    await h.runTimers();
    h.classes.add('show');
    await h.runTimers();
    await h.runTimers();
    assert.equal(h.hideCalls(), 0);
    assert.equal(h.disposeCalls(), 0);
    assert.equal(h.showCalls(), 1);
});
