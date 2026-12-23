//
// tests/js/api.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../../app/static/js/api.js', import.meta.url), 'utf8');

function storage(values) {
    return {
        get length() { return values.size; },
        key: (index) => [...values.keys()][index],
        removeItem: (key) => values.delete(key),
    };
}

function createClient(fetch, { local = new Map(), session = new Map(), document } = {}) {
    const timers = new Map();
    let reconnects = 0;
    const window = {
        location: { origin: 'https://wirebuddy.test', pathname: '/nodes' },
        WBReconnect: { start: () => { reconnects += 1; } },
    };
    const context = {
        window, URL, AbortController, fetch, document,
        localStorage: storage(local), sessionStorage: storage(session),
        setTimeout: (callback) => {
            const id = Symbol();
            timers.set(id, callback);
            return id;
        },
        clearTimeout: (id) => timers.delete(id),
    };
    vm.runInNewContext(source, context);
    return { window, timers, reconnects: () => reconnects, logout: () => context.logout() };
}

for (const cancel of ['TIMEOUT', 'ABORTED']) {
    test(`a pending response body is cancelled with ${cancel}`, async () => {
        const external = new AbortController();
        const bodyStarted = Promise.withResolvers();
        const client = createClient(async (_url, { signal }) => ({
            status: 200,
            ok: true,
            headers: new Headers({ 'Content-Type': 'application/json' }),
            json: () => new Promise((_resolve, reject) => {
                signal.addEventListener('abort', () => reject(signal.reason), { once: true });
                bodyStarted.resolve();
            }),
        }));
        const result = client.window.apiCall('GET', '/api/nodes', null, { signal: external.signal });
        await bodyStarted.promise;
        assert.equal(client.timers.size, 1);
        if (cancel === 'TIMEOUT') [...client.timers.values()][0]();
        else external.abort();
        await assert.rejects(result, { code: cancel });
        assert.equal(client.timers.size, 0);
        assert.equal(client.reconnects(), 0);
    });
}

test('sign-out cleanup drops legacy and per-user speedtest storage without clearing preferences', async () => {
    const local = new Map([['wb_nodes_active_speedtests', 'old nodes'], ['theme', 'dark']]);
    const session = new Map([['wb_nodes_active_speedtests:42', 'current nodes'], ['unrelated', 'keep']]);
    const { window } = createClient(async () => new Response(null, { status: 401 }), { local, session });
    await assert.rejects(window.apiCall('GET', '/api/nodes'), { code: 'AUTH_EXPIRED' });
    assert.deepEqual([...local], [['theme', 'dark']]);
    assert.deepEqual([...session], [['unrelated', 'keep']]);
    assert.equal(window.location.href, '/login');
});
test('logout redirects and resolves when the CSRF token is missing', async () => {
    const requests = [];
    const document = { querySelector: () => null, body: { dataset: {} } };
    const { window, logout } = createClient(async (url) => { requests.push(url); return new Response(null, { status: 204 }); }, { document });
    const quietConsole = console.error;
    console.error = () => { };
    try {
        await logout();
    } finally {
        console.error = quietConsole;
    }
    assert.equal(window.location.href, '/login');
});
test('logout sends the CSRF header and redirects when the token is present', async () => {
    const requests = [];
    const document = { querySelector: () => ({ content: 'tok' }), body: { dataset: {} } };
    const { window, logout } = createClient(async (url, init) => { requests.push([url, init.headers['X-CSRF-Token']]); return new Response(null, { status: 204 }); }, { document });
    await logout();
    assert.deepEqual(requests, [['/api/logout', 'tok']]);
    assert.equal(window.location.href, '/login');
});
