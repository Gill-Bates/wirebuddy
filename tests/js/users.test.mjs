//
// tests/js/users.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// users.js runs as a classic script against a stub DOM; only the behaviour
// the tests drive is modelled.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../../app/static/js/users.js', import.meta.url), 'utf8');
function makeElement(id) {
    const classes = new Set();
    const handlers = {};
    return {
        id,
        value: '',
        disabled: false,
        required: false,
        innerHTML: '',
        textContent: '',
        className: '',
        dataset: {},
        classList: {
            add: (...v) => v.forEach((c) => classes.add(c)),
            remove: (...v) => v.forEach((c) => classes.delete(c)),
            toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
            contains: (c) => classes.has(c),
        },
        addEventListener: (type, fn) => { (handlers[type] ||= []).push(fn); },
        querySelector: () => null,
        querySelectorAll: () => [],
        appendChild() {},
        handlers,
    };
}
function loadUsers({ api, config = {} }) {
    const elements = new Map();
    const get = (id) => {
        if (!elements.has(id)) elements.set(id, makeElement(id));
        return elements.get(id);
    };
    get('wb-page-config').dataset = { currentUserId: '1', isAdmin: 'true', ...config };
    const alerts = [];
    const document = {
        getElementById: get,
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: () => makeElement('created'),
        addEventListener() {},
        body: makeElement('body'),
    };
    const window = { location: { search: '', pathname: '/users', href: '/users' }, matchMedia: () => ({ matches: false }) };
    vm.runInNewContext(source, {
        window, document, api,
        URLSearchParams,
        setTimeout: () => 0,
        clearTimeout() {},
        wbAlert: async (message, type) => { alerts.push([message, type]); },
        wbToast() {},
        wbConfirm: async () => true,
        bootstrap: { Modal: { getInstance: () => null, getOrCreateInstance: () => ({ show() {}, hide() {} }) } },
        console,
    });
    return { get, alerts, window };
}
async function submitPasswordChange(page, { isSelf }) {
    const modal = page.get('changePasswordModal');
    modal.dataset.userId = '1';
    modal.dataset.isSelf = String(isSelf);
    page.get('new-password-change').value = 'Valid-Passw0rd!';
    page.get('verify-password').value = 'Valid-Passw0rd!';
    page.get('current-password').value = 'old';
    const button = makeElement('submit');
    button.innerHTML = 'Change';
    const form = page.get('change-password-form');
    form.querySelector = () => button;
    await form.handlers.submit[0].call(form, { preventDefault() {} });
    return button;
}
test('a failed change of the own password re-enables the submit button', async () => {
    const page = loadUsers({ api: async () => { throw new Error('Invalid current password'); } });
    const button = await submitPasswordChange(page, { isSelf: true });
    assert.equal(button.disabled, false);
    assert.equal(button.innerHTML, 'Change');
    assert.match(page.alerts[0][0], /Invalid current password/);
});
test('a successful change of the own password keeps the button locked while redirecting', async () => {
    const page = loadUsers({ api: async () => ({}) });
    const button = await submitPasswordChange(page, { isSelf: true });
    assert.equal(button.disabled, true);
});
