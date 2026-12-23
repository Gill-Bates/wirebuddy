//
// app/static/js/otp-setup.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

(() => {
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
    const username = document.body.dataset.username || '';
    const OTP_LENGTH = 6;
    const BLOB_REVOKE_DELAY_MS = 10000;
    let recoveryDownloadToken = '';
    let submitting = false;
    let recoveryZipDownloaded = false;

    /**
     * Sanitize a filename from Content-Disposition header.
     * Removes control characters, path separators, and limits length.
     */
    function sanitizeDownloadFilename(name, fallback) {
        const cleaned = String(name || '')
            .replace(/[\\/\x00-\x1F\x7F]/g, '_')
            .trim()
            .slice(0, 160);
        return cleaned && !/^\.+$/.test(cleaned) ? cleaned : fallback;
    }

    /**
     * Validate a QR code data URL - only allow PNG or SVG base64 data URIs.
     */
    function isSafeQrDataUrl(value) {
        return /^data:image\/(png|svg\+xml);base64,/i.test(String(value || ''));
    }

    const FETCH_TIMEOUT_MS = 15000;

    // Shared api() from api.js adds CSRF, same-origin check and a 15 s timeout.
    function api(method, url, body = null) {
        return window.apiCall(method, url, body);
    }

    // Blob responses cannot go through api(), so bound them with an abort timer.
    async function fetchWithTimeout(url, options, timeoutMs = FETCH_TIMEOUT_MS) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            return await fetch(url, { ...options, signal: controller.signal });
        } catch (error) {
            if (error?.name === 'AbortError') throw new Error('Request timed out');
            throw error;
        } finally {
            clearTimeout(timer);
        }
    }

    function showError(msg) {
        const el = document.getElementById('error-alert');
        el.textContent = msg;
        showElement(el);
    }

    function hideError() {
        hideElement(document.getElementById('error-alert'));
    }

    function clearSensitiveData() {
        document.getElementById('otp-secret').value = '';
        // removeAttribute, not src='': an empty src resolves to the page URL and
        // the browser would fetch the document again as an image.
        document.getElementById('otp-qr-image').removeAttribute('src');
        document.querySelectorAll('.otp-digit').forEach(d => d.value = '');
    }

    function clearAllSensitiveData() {
        recoveryDownloadToken = '';
        document.getElementById('recovery-codes').textContent = '';
        clearSensitiveData();
    }

    function extractSecretFromProvisioningUri(value) {
        try {
            const parsed = new URL(String(value || ''));
            return parsed.searchParams.get('secret') || '';
        } catch {
            return '';
        }
    }

    async function loadSetup() {
        try {
            const data = await api('GET', '/api/me/otp/setup');
            if (!isSafeQrDataUrl(data.qr_code_data_url)) {
                throw new Error('Invalid QR code image received');
            }
            document.getElementById('otp-qr-image').src = data.qr_code_data_url;
            document.getElementById('otp-secret').value = extractSecretFromProvisioningUri(data.provisioning_uri);
            hideElement(document.getElementById('qr-loading'));
            showElement(document.getElementById('otp-qr-image'));
            document.querySelector('.otp-digit[data-index="0"]').focus();
        } catch (error) {
            showError('Failed to load OTP setup: ' + error.message);
            hideElement(document.getElementById('qr-loading'));
        }
    }

    function initOtpDigits() {
        const digits = document.querySelectorAll('.otp-digit');
        const confirmBtn = document.getElementById('confirm-btn');

        function getCode() {
            return Array.from(digits).map(d => d.value).join('');
        }

        function updateButton() {
            const code = getCode();
            confirmBtn.disabled = submitting || code.length !== OTP_LENGTH || !new RegExp(`^\\d{${OTP_LENGTH}}$`).test(code);
        }

        /**
         * Write `value` into the boxes starting at `startIdx`, one character
         * each, and move focus to the first still-empty box.
         */
        function fillFrom(startIdx, value) {
            const count = Math.min(value.length, digits.length - startIdx);
            if (count === 0) {
                digits[startIdx].value = '';
                return;
            }
            for (let i = 0; i < count; i++) {
                digits[startIdx + i].value = value[i];
            }
            digits[Math.min(startIdx + count, digits.length - 1)].focus();
        }

        digits.forEach((input, idx) => {
            input.addEventListener('input', (e) => {
                // Autofill drops the whole code into one box without firing a
                // paste event, so spread it instead of keeping the last character.
                fillFrom(idx, e.target.value.replace(/\D/g, ''));

                updateButton();

                const code = getCode();
                if (code.length === OTP_LENGTH && new RegExp(`^\\d{${OTP_LENGTH}}$`).test(code)) {
                    submitCode(code);
                }
            });

            input.addEventListener('keydown', (e) => {
                if (e.key === 'Backspace' && !e.target.value && idx > 0) {
                    digits[idx - 1].focus();
                }
            });

            input.addEventListener('paste', (e) => {
                e.preventDefault();
                const paste = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '').slice(0, OTP_LENGTH);
                fillFrom(0, paste);
                updateButton();
                // Do not auto-submit on paste; allow user to verify before submit.
            });
        });

        confirmBtn.addEventListener('click', () => submitCode(getCode()));
    }

    async function submitCode(code) {
        if (submitting) return;
        submitting = true;

        hideError();
        const confirmBtn = document.getElementById('confirm-btn');
        confirmBtn.disabled = true;
        confirmBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Verifying...';

        try {
            const data = await api('POST', '/api/me/otp/confirm', { code });
            recoveryDownloadToken = String(data.recovery_download_token || '').trim();
            if (!recoveryDownloadToken) {
                throw new Error('Recovery download token missing');
            }

            // Clear sensitive QR/secret data before showing recovery codes
            clearSensitiveData();

            hideElement(document.getElementById('step-qr'));
            showElement(document.getElementById('step-recovery'));
            document.getElementById('recovery-codes').textContent = 'Recovery codes are ready. Download the ZIP now; it can only be downloaded once.';
            recoveryZipDownloaded = false;
            document.getElementById('continue-btn').disabled = true;
            document.getElementById('download-codes-btn').disabled = false;
            document.getElementById('download-codes-btn').innerHTML = '<span class="material-icons align-middle me-1 otp-icon-sm">download</span>Download Recovery Codes (ZIP)';
        } catch (error) {
            confirmBtn.disabled = false;
            confirmBtn.innerHTML = '<span class="material-icons align-middle me-1">check_circle</span>Verify & Activate';
            showError(error?.message || 'Verification failed');
            // Shake + red flash, then clear for re-entry
            const allDigits = document.querySelectorAll('.otp-digit');
            allDigits.forEach(d => {
                d.classList.add('otp-error');
                d.setAttribute('aria-invalid', 'true');
            });
            setTimeout(() => {
                allDigits.forEach(d => {
                    d.classList.remove('otp-error');
                    d.removeAttribute('aria-invalid');
                    d.value = '';
                });
                confirmBtn.disabled = true;
                document.querySelector('.otp-digit[data-index="0"]')?.focus();
            }, 600);
        } finally {
            submitting = false;
        }
    }

    document.getElementById('copy-secret-btn').addEventListener('click', () => {
        const secret = document.getElementById('otp-secret').value;
        const btn = document.getElementById('copy-secret-btn');
        const original = btn.innerHTML;
        navigator.clipboard.writeText(secret).then(() => {
            btn.innerHTML = '<span class="material-icons otp-icon-sm" aria-hidden="true">check</span>';
            setTimeout(() => {
                btn.innerHTML = original;
            }, 1500);
        }).catch(() => {
            showError('Copy failed — please select and copy manually.');
        });
    });

    document.getElementById('download-codes-btn').addEventListener('click', async () => {
        const btn = document.getElementById('download-codes-btn');
        if (!recoveryDownloadToken) {
            showError('Recovery download token missing. Please verify OTP again.');
            return;
        }
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Preparing ZIP...';

        try {
            const response = await fetchWithTimeout('/api/me/otp/recovery-codes/zip', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken,
                },
                credentials: 'same-origin',
                body: JSON.stringify({ token: recoveryDownloadToken }),
            });

            if (!response.ok) {
                let message = 'Download failed';
                try {
                    const err = await response.json();
                    message = err.detail || message;
                } catch (_) {
                    // Keep default message when response is not JSON
                }
                throw new Error(message);
            }

            const blob = await response.blob();
            const disposition = response.headers.get('Content-Disposition') || '';
            const match = disposition.match(/filename="([^"]+)"/i);
            const safeUsername = (username || 'user').replace(/[^a-zA-Z0-9_-]/g, '_');
            const fallback = `wirebuddy-recovery-codes-${safeUsername}.zip`;
            const filename = sanitizeDownloadFilename(
                match && match[1] ? match[1] : fallback,
                fallback,
            );

            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = filename;
            document.body.appendChild(link);
            link.click();
            link.remove();
            // WebKit may start reading the blob after click(); the token is single-use, so no retry.
            setTimeout(() => URL.revokeObjectURL(url), BLOB_REVOKE_DELAY_MS);

            recoveryZipDownloaded = true;
            document.getElementById('continue-btn').disabled = false;
            recoveryDownloadToken = '';
            btn.innerHTML = '<span class="material-icons align-middle me-1 otp-icon-sm">check</span>ZIP Downloaded';
        } catch (error) {
            showError(error.message || 'Download failed');
            btn.disabled = false;
            btn.innerHTML = '<span class="material-icons align-middle me-1 otp-icon-sm">download</span>Download Recovery Codes (ZIP)';
        }
    });

    document.getElementById('continue-btn').addEventListener('click', () => {
        if (!recoveryZipDownloaded) {
            showError('Please download the recovery codes ZIP before continuing.');
            return;
        }
        // Clear sensitive data before navigation
        recoveryDownloadToken = '';
        document.getElementById('recovery-codes').textContent = '';
        window.location.href = '/ui/dashboard';
    });

    // Hide QR image until loaded
    hideElement(document.getElementById('otp-qr-image'));
    window.addEventListener('beforeunload', clearAllSensitiveData);

    // Initialize
    initOtpDigits();
    loadSetup();
})();
