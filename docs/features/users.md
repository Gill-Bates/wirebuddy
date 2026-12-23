# User Management

WireBuddy supports multiple local accounts with administrator and read-only
roles. Administrators manage accounts from the top-level **Users** page.

## Roles

| Role | Access |
|---|---|
| **Administrator** | Full UI and API access, including users, interfaces, peers, DNS, nodes, and settings |
| **User** | Read-only operational access; configuration-changing API calls remain restricted |

The last administrator cannot be demoted or deleted. Administrators also
cannot demote, deactivate, or delete their own account through user management.

## Creating a User

Open **Users → Add User**. A user consists of:

- a unique username
- a password
- the administrator-role switch

WireBuddy does not currently store user email addresses, full names, or profile
descriptions.

Usernames are normalized to lowercase and must:

- contain 3–64 characters
- start and end with a letter or number
- contain only letters, numbers, `-`, or `_`
- avoid consecutive `-`/`_` characters

## Password Policy

Passwords must:

- contain 8–256 characters
- avoid control characters and known common passwords
- satisfy at least three of these four categories:
  - uppercase letter
  - lowercase letter
  - number
  - supported special character

The initial `admin` password is generated on first startup and printed once to the
console, never logged or stored. First login requires replacing it.

An administrator reset also invalidates the user's sessions and requires the
user to choose a different password at next login. A user changing their own
password must provide the current password.

## Editing and Deleting

Administrators can change another account's username, role, and active status.
Deleting or deactivating an account invalidates its access. Deletion also
removes the account's 2FA and passkey records.

Users may update their own username through the API, but the current web user
management page is administrator-only.

## Two-factor authentication (2FA)

Two-factor authentication uses an authenticator application (TOTP). Administrators enroll their own
account on the **Users** page and can start enrollment for another user; that user
completes setup on their next login. Read-only users cannot open the **Users** page,
so an administrator starts and disables 2FA for them.

Enrollment flow:

1. Open **Users → 2FA Settings** for the account.
2. Start 2FA enrollment.
3. The account owner scans the QR code on the 2FA setup page.
4. Confirm with a valid 6–8 digit authenticator code (TOTP).
5. Download and store the one-time recovery-code ZIP.

WireBuddy generates eight single-use recovery codes. Recovery codes are not
returned by later API calls and cannot be displayed again.
To get a new set, disable 2FA and enable it again; this replaces the whole old set at once.
Codes issued by versions before keyed storage no longer work; the Users page
marks accounts that still hold such a set. If a user with 2FA can no longer sign in
because only old codes are left, another administrator disables that account's 2FA
(the administrator's own password is required); the user then enables it again.
A single administrator uses the
[container reset command](../troubleshooting.md#login-totp-and-passkeys).

Enrollment cannot be started again for an account that already has 2FA enabled;
the request is rejected with `409`. Disable 2FA first, which enforces the
reauthentication described below, then enroll again.

Disabling 2FA requires reauthentication:

- Account owner: current password or a valid authenticator code (TOTP)
- Administrator acting on another user: the administrator's own password

Authenticator codes are single-use. A code accepted for signing in, for confirming
enrollment or for disabling 2FA cannot be used a second time within its
30-second window, so a code observed in one step cannot be replayed in another.

Enabling, confirming, or disabling 2FA revokes existing sessions where needed.

## Passkeys

From **Users → Passkey Settings**, administrators can register and remove their
own passkeys, optionally with a device name, and view or reset the passkeys of
another user. Read-only users register a passkey through onboarding, which an
administrator starts or disables through the API.

Each account holds at most 20 passkeys.

See [Passkeys](../security/passkeys.md) for setup and environment options.

## Sessions

Login creates a session token, delivered to the browser in the `auth_token`
cookie. WireBuddy stores only its hash.

- Initial idle expiry: 1 hour
- Cookie-authenticated activity extends the idle expiry
- Absolute lifetime: 24 hours from login
- Bearer-token API use does not refresh expiry

Logging out removes the current token. Password changes, password resets, and
security-state changes revoke relevant account sessions.

There is currently no UI for listing devices, revoking an individual remote
session, or changing session duration.

## Login Information

The user table shows the most recent login timestamp and IP address, including
available GeoIP details. WireBuddy does not currently provide a per-user login
history page or a general audit-log export UI.

## API Access

WireBuddy does not have a separate long-lived API-token subsystem. Automation
uses the same opaque session token returned by login:

```bash
curl -H "Authorization: Bearer SESSION_TOKEN" \
  https://vpn.example.com/api/wireguard/peers
```

Bearer use is subject to the same session expiry and account permissions as
browser authentication. See [API Authentication](../api/authentication.md).

## User Endpoints

- `GET /api/users`
- `POST /api/users`
- `GET /api/users/{user_id}`
- `PATCH /api/users/{user_id}`
- `DELETE /api/users/{user_id}`
- `POST /api/users/{user_id}/change-password`
- `POST /api/users/me/complete-required-change`
- `POST /api/users/{user_id}/reset-password`
- `POST /api/users/{user_id}/otp/enable`
- `POST /api/users/{user_id}/otp/confirm`
- `POST /api/users/{user_id}/otp/disable`

Permissions differ by endpoint; consult [API Endpoints](../api/endpoints.md)
and Swagger for schemas.

## Best Practices

- Use a separate account for each administrator.
- Register passkeys or enable TOTP for administrator accounts.
- Keep recovery-code downloads offline and protected.
- Disable accounts immediately when access is no longer needed.
- Use HTTPS and configure trusted proxy CIDRs precisely.

## Related

- [Authentication](../security/authentication.md)
- [Passkeys](../security/passkeys.md)
- [Security Best Practices](../security/best-practices.md)
