# Authentication

WireBuddy supports multiple authentication paths with shared session handling.

## Authentication Methods

| Method | Security Level | Typical Use |
|---|---|---|
| Passkeys (WebAuthn) | Very high | Recommended primary method |
| Password + MFA (TOTP) | High | Strong fallback/traditional flow |
| Password only | Lower | Legacy/minimal setups |

## Core Login Flow

```mermaid
graph TD
    A[User] --> B{Passkey available?}
    B -->|Yes| C[Passkey login]
    B -->|No| D[Username + password]
    D --> E{MFA required?}
    E -->|Yes| F[TOTP verify]
    E -->|No| G[Authenticated]
    C --> G
    F --> G
```

## Password Security

- PBKDF2-SHA256
- 600,000 iterations
- Random per-password salt
- Constant-time verification

## MFA

TOTP parameters:

- 6 digits
- 30-second period
- Verification window: current step only; each code is accepted once

Enabling 2FA produces eight one-time recovery codes. Codes issued before 2.1.0 no longer work; disable 2FA and enable it again to replace the set. A restored backup accepts the new codes only when `WIREBUDDY_SECRET_KEY` is unchanged.

If an account has no working second factor, another administrator can disable its 2FA under **Users → 2FA Settings** with their own password (API: `POST /api/users/{id}/otp/disable`). If no administrator can sign in, use the [container reset command](../troubleshooting.md#login-totp-and-passkeys).

## Passkeys

WireBuddy supports WebAuthn passkeys for passwordless authentication.

- Platform authenticators (for example Touch ID, Windows Hello)
- Security keys
- Phishing-resistant public-key cryptography

See [Passkeys](passkeys.md).

## Session Model

- The server stores only a hash of the session token
- Clients authenticate with the `auth_token` cookie or a Bearer header
- A session expires after 1 hour of inactivity and at the latest 24 hours after login
- Only cookie-authenticated activity extends the idle expiry
- Logout invalidates the session immediately

Password resets and account deactivation invalidate access even when they overlap
an in-progress sign-in, passkey registration or mandatory password change.

## API Authentication Notes

Programmatic API clients use:

```text
Authorization: Bearer <auth_token>
```

This is the same session-token model as browser auth, not a separate API-token
product.

Node sync endpoints use dedicated node auth (a per-node bearer session secret)
and are separate from user session auth. A client-certificate fingerprint is
checked additionally only when an mTLS proxy listed in
`WIREBUDDY_MTLS_PROXIES` injects it. With built-in HTTPS or
`WIREBUDDY_REQUIRE_HTTPS_AUTH`, node authentication over plain HTTP is rejected
(loopback excepted), as for logins and enrollment.

## CSRF Protection

State-changing browser requests use CSRF defenses (double-submit pattern plus
origin checks). Read-only requests are unaffected.

## Rate Limiting

Authentication-related routes are rate-limited with progressive lockout for
failed attempts. See [Rate Limiting](rate-limiting.md).

## Audit and Monitoring

Authentication-relevant events are logged, including:

- Login success/failure
- MFA verification events
- Passkey registration/authentication events
- Session invalidation actions

If no administrator can sign in, the
[container reset command](../troubleshooting.md#login-totp-and-passkeys) restores one
account and records it in `audit.log` in the data directory.

## Best Practices

### Users

1. Prefer passkeys where possible.
2. Enable MFA when using passwords.
3. Use unique strong passwords.
4. Keep a fallback method for account recovery.

### Admins

1. Enforce least privilege for admin users.
2. Review auth-related logs regularly.
3. Use HTTPS everywhere.
4. Configure trusted proxy setup correctly.

## Next Steps

- [Passkeys](passkeys.md)
- [Rate Limiting](rate-limiting.md)
- [Security Overview](overview.md)
