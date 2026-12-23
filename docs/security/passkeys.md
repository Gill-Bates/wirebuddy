# Passkeys (WebAuthn)

WireBuddy supports passwordless authentication using Passkeys (WebAuthn/FIDO2).

## Overview

Passkeys provide:

- **Passwordless Login:** No password required
- **Origin-Bound:** Each passkey is bound to the site (relying party ID) it was
  registered for, so a lookalike site cannot request a valid signature
- **Fast Authentication:** Touch ID, Face ID, or security key
- **Public Key Cryptography:** The server stores only the public key; the private
  key stays on the authenticator

## How Passkeys Work

```mermaid
sequenceDiagram
    participant User
    participant Browser
    participant WireBuddy
    participant Authenticator
    
    User->>Browser: Click "Sign in with passkey"
    Browser->>WireBuddy: Request challenge
    WireBuddy->>Browser: Return challenge + allowed credentials
    Browser->>Authenticator: Request signature
    Authenticator->>User: Verify (fingerprint/PIN)
    User->>Authenticator: Provide biometric
    Authenticator->>Browser: Signed response
    Browser->>WireBuddy: Submit signature
    WireBuddy->>Browser: Authentication successful
```

## Supported Authenticators

### Platform Authenticators

Built into your device:

- **macOS/iOS:** Touch ID, Face ID
- **Windows:** Windows Hello (fingerprint, face, PIN)
- **Android:** Fingerprint, face unlock, screen lock

### Security Keys (Cross-Platform)

External hardware keys:

- **YubiKey** (5 series)
- **Google Titan Security Key**
- **Feitian keys**
- Any FIDO2-certified key

## Browser Support

Use a current browser with WebAuthn support. Exact authenticator capabilities
depend on the browser, operating system, and security key rather than WireBuddy.

## Setup and Usage

### For Users

Administrators register their own passkeys:

1. Sign in with your existing method (password and optional MFA).
2. Open **Users** and click **Passkey Settings** for your own account.
3. Optional: enter a device name.
4. Click **Add Passkey**.
5. Complete the browser authenticator prompt (Touch ID, Face ID, Windows Hello, or a security key).

Read-only users cannot open the **Users** page. They register a passkey through
admin-driven onboarding.

### Admin-driven Onboarding

An administrator enables passkey onboarding for a user with
`POST /api/passkeys/enable/{user_id}`; the web UI has no control for this.
At the next login the user is prompted to register a passkey.

### Login with Passkey

1. Open the login page.
2. Click **Sign in with Passkey** (username is optional for discoverable credentials).
3. Complete authenticator verification.

### Fallback Behavior

Passkeys are optional; password login stays available. See
[Authentication](authentication.md#authentication-methods).

## Managing Passkeys

### Available Actions

In **Users → Passkey Settings**, an administrator can:

- list, add (up to the per-user limit), and delete their own passkeys
- view another user's passkeys and remove all of them with **Reset All Passkeys**

Deleting your last passkey, or a reset by an administrator, signs the account
out of all sessions.

## Configuration

Passkeys need no configuration when WireBuddy is opened over HTTPS under a domain
name: the RP ID and expected origin come from the request. `localhost` also works
over HTTP. Plain HTTP on any other host is rejected with HTTP 400.

Configured values take precedence:

- The public URL (`WIREBUDDY_PUBLIC_ORIGIN` or the saved setting) fixes the
  origin and RP ID. It must exactly match the browser-visible scheme, host, and
  port.
- `PASSKEY_RP_ID` overrides only the RP ID, for example to use a parent domain.

Behind a TLS-terminating reverse proxy, the proxy must be trusted and send
`X-Forwarded-Proto: https`, unless a public URL is configured. A passkey works
only for the RP ID it was registered under, so changing the domain requires new
passkeys.

The RP ID must be a domain name, never an IP address, and the origin host must
equal it or be a subdomain of it. Any other combination is refused with HTTP
500 ("relying party is misconfigured") before registration or login starts.
Passkeys registered by earlier versions keep working and are part of backups.
Each account holds at most 20 passkeys; registering more answers HTTP 400.

## API Endpoints

The passkey routes under `/api/passkeys` are listed in the
[endpoint reference](../api/endpoints.md#passkeys).

## Troubleshooting

### Passkey Registration Fails

**Problem:** "Registration failed" error

**Causes:**

1. **Browser not supported:** Update browser
2. **HTTPS required:** Passkeys only work over HTTPS
3. **Domain mismatch:** RP ID doesn't match domain
4. **Authenticator unavailable:** Touch ID disabled, security key not inserted

**Solutions:**

- Use a current browser with WebAuthn support
- Access via HTTPS (not HTTP)
- Check authenticator is available and functional

### Passkey Login Fails

**Problem:** "Authentication failed"

**Causes:**

1. **Wrong authenticator:** Using different device/key than registered
2. **Passkey revoked:** Admin deleted passkey
3. **Timeout:** Didn't respond in time (default: 60 seconds)
4. **User verification failed:** Wrong fingerprint/PIN

**Solutions:**

- Use the same authenticator you registered
- Check that the passkey is still listed in **Passkey Settings** (ask an
  administrator if you cannot open it)
- Respond to prompt within 60 seconds
- Retry biometric or enter correct PIN

### Authenticator Prompt Does Not Appear

Platform authenticators (Touch ID, Windows Hello) and security keys are driven by
the browser and operating system, not by WireBuddy. If no prompt appears at all,
confirm the authenticator works on another WebAuthn site such as
[the Auth0 WebAuthn demo](https://www.webauthn.me/) before investigating WireBuddy.

If it works there but not here, the cause is on the WireBuddy side and is almost
always one of:

- the page was reached over plain HTTP from a non-localhost host;
- `PASSKEY_RP_ID` or the public URL does not match the browser-visible origin
  exactly, including port;
- a reverse proxy rewrites the Host header so the derived RP ID differs from what
  the browser sees.

## Best Practices

### For Users

- Register at least two passkeys (daily device + backup key/device).
- Use clear device names at registration time.
- Keep a non-passkey fallback method available.

### For Admins

- Use onboarding for users who cannot register on their own, and verify that
  they completed it.
- Keep a recovery procedure for lost authenticators.
- Reset a user's passkeys only when account recovery requires it.

## Comparison: Passkeys vs Other Methods

A passkey signature is bound to the origin, so a lookalike site cannot obtain
anything replayable; a TOTP code can be relayed by an attacker-controlled proxy.
Passkeys require a registered device, so register a second authenticator (see
[For Users](#for-users_1)). How the methods map onto the login flow is described in
[Authentication](authentication.md#authentication-methods).

## Resources

- [Web Authentication API (MDN)](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API)
- [FIDO Alliance](https://fidoalliance.org/)
- [Passkeys.dev](https://passkeys.dev/)

## Next Steps

- [Authentication Guide](authentication.md) - Overview of auth methods
- [Security Overview](overview.md) - Complete security documentation
- [User Management](../features/users.md) - Managing users
