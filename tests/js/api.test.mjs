//
// tests/js/api.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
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

function createClient(fetch, { local = new Map(), session = new Map() } = {}) {
    const timers = new Map();
    let reconnects = 0;
    const window = {
        location: { origin: 'https://wirebuddy.test', pathname: '/nodes' },
        WBReconnect: { start: () => { reconnects += 1; } },
    };
    vm.runInNewContext(source, {
        window, URL, AbortController, fetch,
        localStorage: storage(local), sessionStorage: storage(session),
        setTimeout: (callback) => {
            const id = Symbol();
            timers.set(id, callback);
            return id;
        },
        clearTimeout: (id) => timers.delete(id),
    });
    return { window, timers, reconnects: () => reconnects };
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
