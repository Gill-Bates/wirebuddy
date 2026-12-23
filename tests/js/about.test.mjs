//
// tests/js/about.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../../app/static/js/about.js', import.meta.url), 'utf8');

function element() {
    const classes = new Set(['d-none']);
    return {
        children: [], textContent: '', dataset: { isAdmin: 'false' },
        classList: {
            add: (...values) => values.forEach((value) => classes.add(value)),
            remove: (...values) => values.forEach((value) => classes.delete(value)),
            contains: (value) => classes.has(value),
        },
        replaceChildren(...children) { this.children = children; },
        appendChild(child) { this.children.push(child); return child; },
        removeAttribute(name) { delete this[name]; },
        addEventListener() {},
    };
}

async function renderUpdate(response) {
    const elements = new Map();
    const document = {
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, element());
            return elements.get(id);
        },
        querySelectorAll() { return []; },
        createElement() { return element(); },
        createTextNode(textContent) { return { textContent }; },
    };
    const window = { location: { origin: 'https://wirebuddy.test' } };
    vm.runInNewContext(source, {
        window, document, URL, api: async () => response,
        setTimeout: () => 1, clearTimeout() {},
    });
    for (let attempt = 0; attempt < 10 && elements.get('update-check-loading')?.classList.contains('d-none') === false; attempt += 1) {
        await new Promise((resolve) => setImmediate(resolve));
    }
    await new Promise((resolve) => setImmediate(resolve));
    return elements;
}

test('GitHub API errors never render an unknown release as the latest version', async () => {
    const elements = await renderUpdate({
        current_version: '2.1.0', latest_version: null, update_available: false,
        error: 'GitHub API error: 403',
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.match(badgeText, /Could not verify the latest version/);
    assert.doesNotMatch(badgeText, /running the latest version/i);
    assert.equal(elements.get('update-latest-version').textContent, '–');
    assert.equal(elements.get('update-error').classList.contains('d-none'), false);
    assert.equal(elements.get('update-error-text').textContent, 'GitHub API error: 403');
});

test('a locally newer stable version is not described as a prerelease', async () => {
    const elements = await renderUpdate({
        current_version: '2.1.0', latest_version: '2.0.1', update_available: false,
        error: null,
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.match(badgeText, /newer than the latest published release/i);
    assert.doesNotMatch(badgeText, /pre-release/i);
});

test('an invalid latest tag cannot be presented as a verified release', async () => {
    const elements = await renderUpdate({
        current_version: '2.1.0', latest_version: 'not-a-release', update_available: false,
        error: null,
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.match(badgeText, /Could not verify the latest version/);
    assert.doesNotMatch(badgeText, /running the latest version/i);
});

test('an invalid current version cannot be presented as up to date', async () => {
    const elements = await renderUpdate({
        current_version: 'dev', latest_version: '2.0.1', update_available: false,
        error: null,
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.match(badgeText, /Could not verify the latest version/);
    assert.doesNotMatch(badgeText, /running the latest version/i);
});
test('a final release outranks its own prerelease tag', async () => {
    const elements = await renderUpdate({
        current_version: '2.1.0', latest_version: '2.1.0-rc1', update_available: false,
        error: null,
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.match(badgeText, /newer than the latest published release/i);
});
test('a prerelease is not newer than the final release of the same version', async () => {
    const elements = await renderUpdate({
        current_version: '2.1.0-rc1', latest_version: '2.1.0', update_available: false,
        error: null,
    });
    const badgeText = elements.get('update-status-badge').children[0].children.map((child) => child.textContent).join('');
    assert.doesNotMatch(badgeText, /newer than the latest published release/i);
});
