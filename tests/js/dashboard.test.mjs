//
// tests/js/dashboard.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../../app/static/js/dashboard.js', import.meta.url), 'utf8');
// dashboard.js is a page script with top-level state; run one function in a stubbed context.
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
async function refresh(history) {
    const calls = { summary: [], reset: 0, init: 0 };
    const canvas = { hidden: false };
    const emptyClasses = new Set(['d-none']);
    const empty = { classList: { add: (c) => emptyClasses.add(c), remove: (c) => emptyClasses.delete(c) } };
    const context = {
        speedtestRange: null, speedtestNode: null, speedtestChart: null, API_TIMEOUT_MS: 1,
        api: async () => ({ history }),
        document: { getElementById: (id) => (id === 'speedtest-chart' ? canvas : id === 'speedtest-chart-empty' ? empty : null) },
        setChartSummary: (id, text) => calls.summary.push(text),
        resetBandwidthMetric: () => { calls.reset += 1; },
        initSpeedtestChart: () => { calls.init += 1; },
        isAbortError: () => false, console, URLSearchParams,
    };
    vm.runInNewContext(`${extractFunction('refreshSpeedtestChart')}; this.run = refreshSpeedtestChart;`, context);
    await context.run();
    return { calls, canvas, emptyHidden: emptyClasses.has('d-none') };
}
test('a speedtest history of only failed runs shows the empty state, not a stale chart', async () => {
    const result = await refresh([{ status: 'error', ts: '2026-01-01T00:00:00Z' }]);
    assert.equal(result.canvas.hidden, true);
    assert.equal(result.emptyHidden, false);
    assert.equal(result.calls.init, 0);
    assert.equal(result.calls.reset, 1);
    assert.match(result.calls.summary[0], /No successful/);
});
test('an empty speedtest history shows the empty state', async () => {
    const result = await refresh([]);
    assert.equal(result.canvas.hidden, true);
    assert.equal(result.emptyHidden, false);
    assert.match(result.calls.summary[0], /No bandwidth history/);
});
