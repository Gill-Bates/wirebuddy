---
title: Security Overview
---

# Security Overview

WireBuddy combines authenticated web sessions, role checks, CSRF and origin
validation, request throttling, encrypted application secrets, and a restricted
container capability set. Deployment configuration remains part of the security
boundary, especially the secret key, reverse proxy, host firewall, and data
directory.

## Authentication and authorization

WireBuddy supports password login, password plus TOTP, and WebAuthn passkeys.
Accounts have one of two roles:

| Role | Access |
|---|---|
| `admin` | May change interfaces, peers, users, DNS, certificates, backups, and settings |
| `user` | Read-only access to permitted UI and API views |

Passwords are stored with PBKDF2-SHA256 using 600,000 iterations and a random
salt. New passwords must be 8 to 256 characters long, must not be in the
built-in common-password list, and must satisfy at least three of the
uppercase, lowercase, digit, and special-character groups.

TOTP uses six-digit, 30-second codes and produces eight one-time recovery codes
during enrollment. Passkeys store public credential material; private keys stay
with the authenticator. Read-only users have no Users page, see
[Passkeys](passkeys.md#setup-and-usage). See [Authentication](authentication.md) and
[Passkeys](passkeys.md).

## Sessions and browser protection

Successful login creates a random token. Only its SHA-256 hash is stored in
SQLite; the browser receives the token in an `HttpOnly`, `SameSite=Lax` cookie.
Cookie-authenticated activity refreshes the one-hour idle expiry up to a fixed
24-hour maximum. Bearer-token API use does not refresh the expiry. Logout deletes
the current token, while password changes, resets, and account disablement revoke
all sessions for that user.

State-changing cookie-authenticated requests require CSRF validation. WireBuddy
uses a double-submit token and validates browser origins. Configure
`WIREBUDDY_PUBLIC_ORIGIN` and any additional
`WIREBUDDY_CSRF_ALLOWED_ORIGINS` when a reverse proxy changes the public origin.

Responses receive a Content Security Policy, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, and a strict referrer policy. HSTS is emitted
for HTTPS requests or when explicitly forced. Cookie `Secure` handling depends
on trustworthy HTTPS detection; do not trust forwarded headers from arbitrary
clients.

TLS can be terminated either by a trusted reverse proxy or by WireBuddy itself
via **Settings → General → Serve GUI over HTTPS**. With the built-in listener
the request scheme is `https` directly, so `Secure` cookies do not depend on
forwarded-header trust, and logins, node enrollment, and node authentication
over plain HTTP are rejected (loopback peers excepted).
`WIREBUDDY_REQUIRE_HTTPS_AUTH` enforces the same rejection when TLS terminates
at a reverse proxy. See
[Built-in HTTPS Listener](../configuration/security.md#built-in-https-listener).

## Secrets at rest

`WIREBUDDY_SECRET_KEY` is required in master mode and must contain at least 32
UTF-8 bytes. WireBuddy uses it as the vault pepper for WireGuard private keys,
preshared keys, TOTP secrets, and sensitive stored settings.

Current vault writes use Fernet authenticated encryption. A PBKDF2-SHA256 master
derivation (480,000 iterations by default) and per-row HKDF-SHA256 context
produce distinct row keys. Stored session tokens are one-way hashed and TOTP recovery codes are stored as
keyed digests instead of being encrypted.

ACME account and certificate private keys are files under
`/app/data/certs/` with mode `0600`; they are not wrapped by the application
vault. Protect and back up the whole data volume accordingly.

At startup WireBuddy restricts the data directory and its `metrics/` subdirectory
to mode `0700`. It refuses to start when either is a symlink or remains group-
or world-writable.

!!! danger
    Losing or changing `WIREBUDDY_SECRET_KEY` makes existing vault-encrypted
    values unreadable. Keep it outside the repository and retain a secure backup.

## Proxy and host trust

Proxy trust is controlled by a single variable, `WIREBUDDY_TRUSTED_PROXIES`,
which covers both which peers Uvicorn trusts for `X-Forwarded-*` processing
and application-level client-IP/HTTPS detection.

Defaults trust loopback only. Configure the exact proxy address or CIDR and
never use a wildcard. Incorrect trust can let clients spoof addresses used by
rate limiting, audit logs, secure-cookie decisions, or status-page access.

The node mTLS fingerprint header `X-Client-Cert-Fingerprint` is trusted only
from the proxies in `WIREBUDDY_MTLS_PROXIES` (empty by default), independent of
`WIREBUDDY_TRUSTED_PROXIES`. Every proxy in front must strip a client-supplied
copy of that header.

Node hosts that were given the master's `WIREBUDDY_SECRET_KEY` by an earlier
release keep that knowledge. Removing it from `.env` does not undo the exposure; rotate
the key if node hosts are less trusted than the master.

The public status page reads `WIREBUDDY_TRUSTED_PROXIES` with its own trust
rules (loopback plus the explicitly configured CIDRs) and is intended only for
WireGuard-internal clients. Host headers are validated
against `WIREBUDDY_ALLOWED_HOSTS`, or against the host of
`WIREBUDDY_PUBLIC_ORIGIN` when that is unset.

## Rate limiting and lockout

Request limits apply per route and client address, for example 5/minute for
authentication and 3/minute for critical operations. WireBuddy also records failed logins
against source IP, username-plus-IP, and username-wide keys. Exponential
lockouts begin after configurable thresholds and return `429` with
`Retry-After`.

See [Rate Limiting](rate-limiting.md) and
[Environment Variables](../configuration/environment.md#login-lockout-tuning)
for the current defaults.

## Container and network boundary

The supplied Compose service:

```yaml
network_mode: host
cap_drop:
  - ALL
cap_add:
  - NET_ADMIN          # WireGuard interfaces, iptables/nft rules
  - NET_BIND_SERVICE   # Unbound binds the privileged DNS port 53
  - SETUID             # Unbound drops privileges to the 'unbound' user
  - SETGID
  - CHOWN              # hands the DNS query log to that user
  - DAC_OVERRIDE       # root writes into the unbound-owned log directory
  - KILL               # root signals the unbound process (reload, stop)
init: true
pids_limit: 512
security_opt:
  - no-new-privileges:true
```

`cap_drop: ALL`
also strips root's DAC and ID-change privileges. Without those capabilities the
bundled Unbound resolver cannot bind port 53, drop to the `unbound` user, write
its query log, or be reloaded and stopped. Removing any of them breaks DNS at
startup, and removing `KILL` breaks it on reload and stop: Unbound runs as the
`unbound` user, and root may only signal another user's process with
`CAP_KILL`.

The process runs as root inside the container because WireGuard and iptables
management require network administration. It does not run as an unprivileged
UID and the supplied root filesystem is not read-only. Host networking also
means services bind directly on the host; protect the GUI, DNS, and WireGuard
ports with the host and upstream firewalls.

## Operational controls

- The temporary bootstrap admin password is printed once to the console, never
  logged or stored, and must be changed at first login.
- Swagger is disabled unless enabled under **Settings → General** and remains
  admin-authenticated.
- Login, MFA, passkey, password, user, peer, interface, and settings actions
  write security-relevant application logs.
- Backups omit active sessions and login-attempt state. Their integrity key is
  derived from `WIREBUDDY_SECRET_KEY`; transport/storage encryption is the
  operator's responsibility.
- The built-in ACME client stores certificates. When **Serve GUI over HTTPS** is
  enabled, WireBuddy presents them on its own TLS listener. A certificate that
  is not yet valid or does not cover the host name is skipped in favor of the
  self-signed one. Certificates are not renewed automatically, and a restart
  picks up a new one.

## Current product boundaries

The current release does not include an active-session manager, login-history
UI, separate API-token subsystem, Security settings tab, automatic certificate
renewal or hot certificate reload, SIEM export, or built-in
vulnerability/compliance certification.

For a deployment checklist, continue with
[Security Best Practices](best-practices.md) and
[Security Configuration](../configuration/security.md).
