//
// tests/js/login-flow.test.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// The login page loads these scripts as classic scripts in one global scope;
// a helper that only exists inside login.js would lock out every 2FA user.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const LOGIN_SCRIPTS = ['ui-state.js', 'passkeys.js', 'mfa.js', 'login.js'];

function readScript(name) {
    return readFileSync(new URL(`../../app/static/js/${name}`, import.meta.url), 'utf8');
}

function makeElement(doc, id) {
    const classes = new Set();
    const attrs = new Map();
    const handlers = {};
    return {
        id,
        hidden: false,
        disabled: false,
        value: '',
        textContent: '',
        innerHTML: '',
        dataset: {},
        children: [],
        classList: {
            add: (...v) => v.forEach((c) => classes.add(c)),
            remove: (...v) => v.forEach((c) => classes.delete(c)),
            contains: (c) => classes.has(c),
            toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
        },
        offsetWidth: 0,
        setAttribute: (k, v) => attrs.set(k, String(v)),
        getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
        removeAttribute: (k) => attrs.delete(k),
        hasAttribute: (k) => attrs.has(k),
        addEventListener: (type, fn) => { (handlers[type] ||= []).push(fn); },
        replaceChildren(...kids) {
            this.children = kids;
            this.textContent = kids.map((k) => k.textContent || '').join('');
        },
        focus() { doc.activeElement = this; },
        select() {},
    };
}

function loadLoginPage({ api }) {
    const byId = new Map();
    const digits = [];
    const doc = {
        readyState: 'complete',
        activeElement: null,
        getElementById(id) {
            if (!byId.has(id)) byId.set(id, makeElement(doc, id));
            return byId.get(id);
        },
        querySelector: () => makeElement(doc, 'card'),
        querySelectorAll: (sel) => (sel === '.otp-digit' ? digits : []),
        createElement: (tag) => makeElement(doc, tag),
        createTextNode: (text) => ({ textContent: text }),
        addEventListener() {},
    };
    for (let i = 0; i < 6; i++) digits.push(makeElement(doc, `digit-${i}`));

    const sandbox = {
        document: doc,
        navigator: {},
        location: { href: '', assign(url) { this.href = url; } },
        console: { error() {}, warn() {}, debug() {}, log() {} },
        setTimeout, clearTimeout, setInterval, clearInterval,
        api,
        addEventListener() {},
    };
    sandbox.window = sandbox;
    vm.createContext(sandbox);
    for (const name of LOGIN_SCRIPTS) {
        vm.runInContext(readScript(name), sandbox, { filename: name });
    }
    return { doc, sandbox, byId, digits };
}

const isVisible = (el) => !el.classList.contains('is-hidden') && el.hidden !== true;

test('MFA form opens and a rejected code reports the error and re-arms the form', async () => {
    const { sandbox, byId } = loadLoginPage({
        api: async () => { throw Object.assign(new Error('Invalid code'), { status: 401 }); },
    });
    sandbox.showMfaForm('alice', 'tok');
    assert.ok(isVisible(byId.get('mfa-form')));
    assert.ok(!isVisible(byId.get('login-form')));

    const button = byId.get('mfa-submit-btn');
    await sandbox.submitMfa('123456');

    const alert = byId.get('error-alert');
    assert.equal(alert.textContent, 'Invalid code');
    assert.ok(isVisible(alert));
    assert.equal(vm.runInContext('mfaSubmitting', sandbox), false);
    assert.equal(button.hasAttribute('aria-busy'), false);
});

test('MFA verification success navigates to the dashboard', async () => {
    const { sandbox } = loadLoginPage({ api: async () => ({}) });
    sandbox.showMfaForm('alice', 'tok');
    await sandbox.submitMfa('123456');
    assert.equal(sandbox.location.href, '/ui/dashboard');
});

test('an empty recovery code is reported in the login error box', async () => {
    const { sandbox, byId } = loadLoginPage({ api: async () => ({}) });
    sandbox.showMfaForm('alice', 'tok');
    await sandbox.submitRecoveryCode();
    assert.equal(byId.get('error-alert').textContent, 'Please enter a recovery code');
});

test('a failing passkey login reports the error and restores the button', async () => {
    const { sandbox, byId } = loadLoginPage({
        api: async () => { throw new Error('Passkey unavailable'); },
    });
    const button = sandbox.document.getElementById('passkey-login-btn');
    button.innerHTML = 'Sign in with a passkey';
    await sandbox.startPasskeyLogin();
    assert.equal(sandbox.document.getElementById('error-alert').textContent, 'Passkey unavailable');
    assert.equal(button.disabled, false);
    assert.equal(button.innerHTML, 'Sign in with a passkey');
});

test('back to login after the MFA step shows the credential form again', () => {
    const { sandbox, byId } = loadLoginPage({ api: async () => ({}) });
    sandbox.showMfaForm('alice', 'tok');
    sandbox.returnToLoginStep();
    assert.ok(isVisible(byId.get('login-form')));
    assert.ok(!isVisible(byId.get('mfa-form')));
});
test('back to login after a rejected code leaves no stale error state on the credential fields', async () => {
    const { sandbox, byId } = loadLoginPage({
        api: async () => { throw Object.assign(new Error('Invalid code'), { status: 401 }); },
    });
    sandbox.showMfaForm('alice', 'tok');
    await sandbox.submitMfa('123456');
    assert.equal(byId.get('username').getAttribute('aria-invalid'), 'true');
    sandbox.returnToLoginStep();
    const alert = byId.get('error-alert');
    assert.equal(alert.textContent, '');
    assert.ok(!isVisible(alert));
    assert.equal(byId.get('username').hasAttribute('aria-invalid'), false);
    assert.equal(byId.get('password').hasAttribute('aria-invalid'), false);
});
