//
// app/static/js/settings/access.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

(function () {
    'use strict';

    const ENDPOINT = '/api/settings/access';
    const byId = (id) => document.getElementById(id);
    const show = (id, visible) => byId(id)?.classList.toggle('d-none', !visible);

    let state = null;
    let appliedUrl = '';
    let saving = false;
    let saveSeq = 0;

    function render({ keepTyped = false } = {}) {
        const input = byId('public-origin');
        const toggle = byId('require-https-auth');
        if (!input || !toggle || !state) return;
        const origin = state.public_origin;
        const https = state.require_https_auth;

        const typed = keepTyped && input.value !== appliedUrl;
        appliedUrl = (origin.locked ? origin.value : origin.stored) || '';
        if (!typed) input.value = appliedUrl;
        input.disabled = origin.locked || saving;
        byId('btn-public-origin-save').disabled = origin.locked || saving;

        // The server accepts only the address the browser currently uses.
        byId('btn-public-origin-current').textContent = `Use current address: ${window.location.origin}`;
        show('btn-public-origin-current', !origin.locked && window.location.origin !== input.value);

        show('public-origin-locked', origin.locked);
        show('public-origin-invalid', !origin.locked && !!origin.stored && origin.value === null);

        toggle.checked = https.value;
        toggle.disabled = saving || https.locked || (!https.can_enable && !https.value);
        show('require-https-auth-locked', https.locked);
        show('require-https-auth-unavailable', !https.locked && !https.can_enable && !https.value);
        show('require-https-auth-proxy-warning', https.value);
        show('access-restart-notice', state.restart_required);
    }

    async function load() {
        if (!byId('access-settings')) return;
        const seq = saveSeq;
        try {
            const data = await api('GET', ENDPOINT);
            // A save started meanwhile returns newer state than this response.
            if (seq !== saveSeq) return;
            state = data;
            render({ keepTyped: true });
        } catch (error) {
            wbToast('Failed to load access settings: ' + error.message, 'danger');
        }
    }

    // A failed save re-renders the last server state but keeps a typed URL for correction.
    async function save(payload) {
        if (saving || !state) return;
        saving = true;
        saveSeq++;
        let urlSaved = false;
        byId('public-origin').disabled = true;
        byId('btn-public-origin-save').disabled = true;
        byId('require-https-auth').disabled = true;
        try {
            state = await api('PATCH', ENDPOINT, payload);
            urlSaved = 'public_origin' in payload;
            wbToast(state.restart_required ? 'Saved. Restart WireBuddy to apply.' : 'Settings saved', 'success');
        } catch (error) {
            wbToast('Failed to save settings: ' + error.message, 'danger');
        } finally {
            saving = false;
            render({ keepTyped: !urlSaved });
        }
    }

    const saveUrl = () => save({ public_origin: byId('public-origin').value.trim() });
    byId('btn-public-origin-save')?.addEventListener('click', saveUrl);
    byId('public-origin')?.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        void saveUrl();
    });
    byId('btn-public-origin-current')?.addEventListener('click', () => {
        const input = byId('public-origin');
        input.value = window.location.origin;
        show('btn-public-origin-current', false);
        input.focus();
    });
    byId('require-https-auth')?.addEventListener('change', (event) => {
        void save({ require_https_auth: event.target.checked });
    });

    window.WB = window.WB || {};
    window.WB.settingsAccess = { load };
})();
