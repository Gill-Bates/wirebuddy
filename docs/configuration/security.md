# Security Configuration

WireBuddy applies its core security controls by default. There is no separate
**Settings → Security** tab in the current UI. Account security is managed from
**Users**, while deployment controls are configured under **Settings → General**,
through environment variables, and in the reverse proxy.

## Passwords

Passwords are hashed with PBKDF2-HMAC-SHA256 using 600,000 iterations and a
random per-password salt.

The enforced password policy is:

- minimum 8 characters
- maximum 4096 bytes (UTF-8)
- no control characters or known common passwords
- at least three of uppercase, lowercase, number, and special character

The bootstrap administrator's random temporary password is printed once to the
console at first startup, never logged and never stored. It must be replaced at
first login. Administrator password resets
also force a change at next login and revoke existing sessions.

Password policy parameters are not configurable in the current UI.

## Sessions and Cookies

Authentication uses random session tokens. The database stores only their
hashes.

- Idle validity starts at 1 hour.
- Cookie-authenticated activity extends the idle expiry.
- Absolute session lifetime is 24 hours.
- The authentication cookie is `HttpOnly` and `SameSite=Lax`.
- The `Secure` flag is enabled when the public URL uses
  `https://`, or when HTTPS is detected: through the built-in HTTPS listener, or
  `X-Forwarded-Proto: https` from a trusted proxy.

There is currently no session-duration setting or active-session management
screen.

## Built-in HTTPS Listener

WireBuddy can terminate TLS itself instead of relying on a reverse proxy.
Enable **Settings → General → Serve GUI over HTTPS**. The setting is read at
startup, so restart WireBuddy afterwards.

This is a single, all-or-nothing switch (API setting `gui_https_enabled` of
`PATCH /api/wireguard/settings`). Enabling it does two things: the GUI port
serves TLS, and logins, node enrollments, and node authentication reject
plain-HTTP transports (loopback is exempt), so
session cookies and node secrets are never sent in clear text. There is no
separate policy toggle. The ACME challenge path is never affected.

To enforce the same plain-HTTP authentication rejection without the built-in
listener, for example when TLS terminates at a reverse proxy, use
[Require HTTPS for authentication](#public-url-and-https-only-authentication).
Loopback peers stay exempt so local HTTP development keeps working.

Which certificate is presented is decided automatically:

1. A **Let's Encrypt** certificate for the configured Server FQDN, if one exists
   under `data/certs/<fqdn>/`, is already valid and not expired, covers the
   FQDN in its subject alternative names, and matches its private key.
   Staging certificates are ignored.
2. Otherwise a **self-signed** certificate, generated on demand into
   `data/certs/_selfsigned/`. Browsers show a trust warning for it.

Request a certificate in **Settings → Let's Encrypt** and restart; the ACME
certificate then replaces the self-signed one automatically. Nothing needs to be
copied by hand, and the two never share files. The Settings page shows which
certificate would be served.

### Let's Encrypt while HTTPS is enabled

ACME HTTP-01 validation always connects to **port 80 over plain HTTP**. Once the
GUI port speaks TLS, WireBuddy therefore also starts a small plaintext listener
that answers only `/.well-known/acme-challenge/…` and redirects everything else
to HTTPS. Certificate issue and renewal keep working, and no authenticated
surface is exposed in clear text.

That listener uses port 80; you cannot change this. The port must be reachable
from the internet, otherwise validation fails. If another service owns port 80,
free the port or let that service forward `/.well-known/acme-challenge/` to
WireBuddy.

Certificates are read at startup only. **Restart WireBuddy after issuing or
renewing a certificate** for the new one to be served.

## HTTPS and Reverse Proxies

If you prefer to terminate TLS upstream instead of using the built-in listener,
leave **Serve GUI over HTTPS** off and terminate in Caddy, nginx, Traefik, or
another trusted reverse proxy. Do not enable both — WireBuddy would then expect
a TLS connection on a port the proxy speaks plain HTTP to.

For a same-host proxy, the Docker defaults trust loopback. For other proxy
addresses, configure:

```bash
WIREBUDDY_TRUSTED_PROXIES=192.168.1.10/32
WIREBUDDY_PUBLIC_ORIGIN=https://vpn.example.com
```

`WIREBUDDY_TRUSTED_PROXIES` controls which proxies may set `X-Forwarded-*`, and
therefore how client IP addresses and HTTPS are detected. Do not use
broad CIDRs unless the complete range is controlled by your proxy
infrastructure.

HSTS is emitted only for requests detected as HTTPS. Set
`WIREBUDDY_FORCE_HSTS=1` only when TLS terminates upstream and scheme detection
cannot be made reliable.

See [Environment Variables](environment.md#reverse-proxy-and-origin-handling)
and [Installation](../getting-started/installation.md#reverse-proxy).

## Public URL and HTTPS-only Authentication

Administrators can set both values under **Settings → General**. They apply
after a restart.

| Setting | Effect | Environment variable |
|---|---|---|
| **Public URL** | Fixes the browser address used for CSRF checks, passkeys, Host validation, and `Secure` cookies | `WIREBUDDY_PUBLIC_ORIGIN` |
| **Require HTTPS for authentication** | Refuses sign-in and node authentication over plain HTTP, except from loopback | `WIREBUDDY_REQUIRE_HTTPS_AUTH` |

A set environment variable takes precedence and locks the field in the UI.

To prevent a lock-out, WireBuddy checks each change against your current
connection:

- The public URL must equal the address in your browser.
- The HTTPS requirement can be enabled only while you use HTTPS.

To change an active public URL:

1. Clear the field and save.
2. Restart WireBuddy.
3. Open WireBuddy under the new address, enter it, and save.
4. Restart WireBuddy again.

A stored `http://` URL is ignored while **Serve GUI over HTTPS** is enabled. A
new host name invalidates existing passkeys.

!!! warning "Proxies without `X-Forwarded-Proto`"
    If your proxy does not send this header, WireBuddy recognizes HTTPS only
    through an `https://` public URL. Clearing the URL while HTTPS is required
    then locks out all users.

If you cannot sign in anymore, see
[Locked out by the public URL or HTTPS requirement](../troubleshooting.md#locked-out-by-the-public-url-or-https-requirement).

## Host Validation

With a public URL, WireBuddy accepts only its hostname and loopback names in the
`Host` header. To set the list explicitly, for example for additional hostnames:

```bash
WIREBUDDY_ALLOWED_HOSTS=vpn.example.com,localhost
```

Leave both unset only when a trusted front-end proxy validates the Host header.
With neither `WIREBUDDY_ALLOWED_HOSTS` nor a
public URL set, WireBuddy logs a warning at startup unless the
listener is bound to loopback only, where it logs an informational message
instead.

## CSRF Protection

Browser mutations use a double-submit CSRF cookie plus Origin/Referer
validation. Cookie-authenticated API requests are protected; header-only Bearer
requests do not rely on cookies and are exempt from CSRF token matching.

For a reverse-proxy deployment, set the public URL in the UI or in `.env`:

```bash
WIREBUDDY_PUBLIC_ORIGIN=https://vpn.example.com
```

Additional legitimate origins can be listed in
`WIREBUDDY_CSRF_ALLOWED_ORIGINS`. CSRF protection cannot be disabled through
the UI.

The CSRF cookie keeps its token. Every safe response (such as a page view)
sends the same token again and extends the cookie lifetime, which is one hour,
so a long browser session does not hit a `403`. A tab left idle for over an hour
without any safe request loses the cookie; reload the page.

## Security Headers

WireBuddy sends these headers by default:

```http
Content-Security-Policy: default-src 'self'; ...
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
```

The CSP permits the map tiles (`services.arcgisonline.com`) and local
application assets. The admin-only `/swagger` page sends its own CSP that also
allows `cdn.jsdelivr.net` for the Swagger UI bundle.
Country flags are served by WireBuddy itself and need no external origin.
There is no custom-CSP editor in the UI.

## Rate Limiting and Login Lockouts

Route rate limits (an in-memory sliding window per route and client address, IPv6 clients counted per /64, applied before authentication) protect login, sensitive writes, expensive operations,
and general API traffic. Exceeded route limits return HTTP `429` with
`Retry-After`.

Failed logins are additionally tracked across:

- source IP
- username plus source IP
- username across changing source IPs

The progressive delays and thresholds can be tuned through the
`WIREBUDDY_LOGIN_*` variables documented under
[Login Lockout Tuning](environment.md#login-lockout-tuning). There is no
rate-limit toggle in the UI.

See [Rate Limiting](../security/rate-limiting.md).

## TOTP and Passkeys

TOTP and passkeys are managed per account from the administrator-only
**Users** page.

- TOTP enrollment requires confirmation before activation.
- Eight one-time recovery codes are delivered through a short-lived download.
  They work only with the same `WIREBUDDY_SECRET_KEY`, also after a restore.
- Disabling TOTP requires reauthentication.
- Passkeys support usernameless login and multiple credentials per account.
- Administrators can initiate onboarding and reset another user's passkeys.

!!! warning "Recovery codes from before 2.1.0 no longer work"
    Disable 2FA and enable it again to get a new set. An account that can only
    sign in with old codes needs another administrator to disable its 2FA, so
    keep a second administrator before updating.

There is no global MFA-enforcement or passkey-policy screen. See
[User Management](../features/users.md) and [Passkeys](../security/passkeys.md).

## Swagger

Swagger is disabled by default. Administrators can enable it under
**Settings → General → API Documentation**.

- UI: `/swagger`
- Schema: `/swagger/openapi.json`
- Access: authenticated administrators only

`SWAGGER_ENABLED` is not an environment variable in the current application.

## Public Status Page

The status page is disabled by default and can be enabled under
**Settings → General → Public Status Page**. It is intended for WireGuard
clients; authenticated administrators have an override.

When a reverse proxy fronts `/status`, list non-loopback proxy CIDRs in
`WIREBUDDY_TRUSTED_PROXIES`. See
[Status Page](status-page.md).

## Secrets at Rest

Sensitive values are stored with authenticated encryption, using a key derived
from `WIREBUDDY_SECRET_KEY`. Do not change `WIREBUDDY_SECRET_KEY`,
`WIREBUDDY_PBKDF2_ITERATIONS`, or `WIREBUDDY_DEPLOYMENT_ID` after encrypted data
exists unless performing a supported migration.

Encrypted data includes WireGuard private keys, preshared keys, and OTP
secrets. Session tokens and 2FA recovery codes are stored only as hashes. ACME account and
certificate private keys are not vault-encrypted; see
[Secrets at rest](../security/overview.md#secrets-at-rest).
The SQLite file itself is not whole-database encrypted; use encrypted storage
when that threat model requires it.

## Container Hardening

The supplied Compose service:

- drops all capabilities and adds back only the seven that are required:
  `NET_ADMIN` for WireGuard and iptables, and `NET_BIND_SERVICE`, `SETUID`,
  `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `KILL` for the bundled Unbound resolver
- enables `no-new-privileges`
- runs an init process (`init: true`) and caps the process count
  (`pids_limit: 512`)
- uses host networking as required by WireGuard
- limits JSON log-file growth

The container runs as root because WireGuard, iptables, Unbound, and network
namespace operations require privileges. Running the current image as an
arbitrary non-root UID or with a read-only root filesystem is not a supported
drop-in configuration.

## Operational Logging

WireBuddy emits structured security-relevant log events for authentication,
password changes, 2FA/passkey changes, and administrative mutations. Each log
line reads `<UTC time> | LEVEL | wirebuddy | message`; warnings and errors go
to stderr, everything else to stdout. There is
no built-in audit-log browser or CSV/syslog export page. Forward container logs
to your logging system when centralized retention or alerting is required.

## Not Currently Implemented

The current release does not provide:

- a Security settings tab
- configurable password history or expiry
- a built-in application IP whitelist
- active-session browsing or individual remote-session revocation
- global MFA enforcement
- custom CSP editing
- a dedicated API-token subsystem
- built-in CrowdSec/fail2ban integration

Implement these controls at the reverse proxy, firewall, identity, or logging
layer where needed.

## Related

- [Security Overview](../security/overview.md)
- [Security Best Practices](../security/best-practices.md)
- [Environment Variables](environment.md)
- [API Authentication](../api/authentication.md)
