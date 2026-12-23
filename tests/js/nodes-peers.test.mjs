//
// tests/js/nodes-peers.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (path) => readFileSync(new URL(`../../app/${path}`, import.meta.url), 'utf8');
const nodesJs = read('static/js/nodes.js');
const peersJs = read('static/js/peers.js');
const nodesHtml = read('templates/nodes.html');

// Source contracts: these pages have no DOM-free entry point to execute.
test('script-built node rows hide the secondary actions on mobile like the server-rendered rows', () => {
    for (const action of ['regenerate-token', 'edit-node', 'delete-node']) {
        const call = new RegExp(`createActionButton\\(\\{\\s*action: '${action}'[\\s\\S]*?\\}\\);`).exec(nodesJs);
        assert.ok(call, `${action} button is built by createActionButton`);
        assert.match(call[0], /className:[^\n]*node-action-secondary[^\n]*d-none d-md-inline-flex/, action);
        const rendered = new RegExp(`class="([^"]*)"\\s+data-action="${action}"`, 'g');
        const classes = [...nodesHtml.matchAll(rendered)].map((m) => m[1]);
        assert.ok(classes.some((c) => c.includes('node-action-secondary')), `${action} template parity`);
    }
});

function extract(source, signature) {
    const start = source.indexOf(signature);
    assert.notEqual(start, -1, `${signature} not found`);
    let depth = 0;
    for (let i = source.indexOf('{', start); i < source.length; i += 1) {
        if (source[i] === '{') depth += 1;
        if (source[i] === '}' && (depth -= 1) === 0) return source.slice(start, i + 1);
    }
    throw new Error('unbalanced function');
}
const abortLike = [
    Object.assign(new Error('x'), { name: 'AbortError' }),
    Object.assign(new Error('x'), { code: 'ABORTED' }),
];
test('peers treat fetch aborts and ApiError ABORTED as aborts, other errors as failures', () => {
    const ctx = {};
    vm.runInNewContext(`${extract(peersJs, 'function isAbortError(')}; this.isAbortError = isAbortError;`, ctx);
    for (const err of abortLike) assert.equal(ctx.isAbortError(err), true);
    assert.equal(ctx.isAbortError(Object.assign(new Error('x'), { code: 'HTTP_500' })), false);
    assert.equal(ctx.isAbortError(null), false);
});
async function pollFailures(error) {
    const ctx = { api: async () => { throw error; }, AbortController, startPolling() {}, console };
    const body = `let _pollSeq = 0, pollController = null, pollFailureCount = 0; const MAX_POLL_FAILURES = 3;`
        + ` ${extract(nodesJs, 'async function refreshNodes(')};`
        + ' this.refreshNodes = refreshNodes; this.count = () => pollFailureCount;';
    vm.runInNewContext(body, ctx);
    await ctx.refreshNodes();
    return ctx.count();
}
test('node polling does not count aborted requests as failures', async () => {
    for (const err of abortLike) assert.equal(await pollFailures(err), 0);
    assert.equal(await pollFailures(Object.assign(new Error('x'), { code: 'HTTP_500' })), 1);
});
test('peers and nodes toggle visibility with classes, not inline display', () => {
    assert.doesNotMatch(peersJs, /\.style\.display\s*=/);
    assert.doesNotMatch(nodesJs, /\.style\.(display|fontSize)\s*=/);
});
