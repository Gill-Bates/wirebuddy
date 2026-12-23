<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-12-22 -->

# api

## Purpose
FastAPI routers for every HTTP surface of WireBuddy: authentication (password, TOTP, passkeys), user management, WireGuard interfaces/peers/settings/statistics, DNS/ad-blocker control, ACME certificates, backup/restore, speedtests, master/node management and node-facing sync endpoints, plus the server-rendered UI pages and public status page.

## Key Files
| File | Description |
|------|-------------|
| `auth.py` | Login, MFA verify, logout, `/me`, OTP setup; `get_current_user`, `require_admin`, trusted-proxy client-IP and HTTPS enforcement, IP lockout; in-memory MFA/recovery caches |
| `passkeys.py` | WebAuthn registration/login on `gillbates-auth-toolkit` (`RelyingParty` from `PASSKEY_RP_ID`/public URL, else the HTTPS or loopback request; plain HTTP is 400, misconfiguration 500), passkey listing/deletion/reset, per-user enable/disable |
| `users.py` | User CRUD, password change/reset, admin OTP enable/confirm/disable; `require_self_or_admin` |
| `wireguard.py` | Aggregator router including the `wireguard_*` routers that define endpoints (order matters: CRUD before interfaces) |
| `wireguard_interfaces.py` | List/get/up/down/restart/config for interfaces |
| `wireguard_interfaces_crud.py` | Create/update/delete interfaces (10/min), next-subnet suggestion. Default PostUp/PostDown hooks come from `app/utils/wireguard_hooks.py`: the `hooks_auto` flag marks generated hooks, which follow an address change on PATCH (`_resolve_update_hooks`); a hook the user supplied clears the flag and is never overwritten |
| `wireguard_peers.py` | Peer CRUD, IP allocation, runtime `wg set`, node notification and tag regeneration |
| `wireguard_peers_config.py` | Per-peer stats, QR code and client config download |
| `wireguard_settings.py` | Global WG settings, global PSK (masked/reveal/generate), update check, traffic accounting status |
| `wireguard_config.py` | Writes `wgX.conf` files to `/etc/wireguard` (contains decrypted keys; regenerated from the encrypted DB on each start, not tmpfs), regenerate/sync helpers |
| `wireguard_isolation.py` | Builds/applies/cleans client-isolation iptables/ip6tables rules |
| `wireguard_utils.py` | Helpers: interface-name validation, `wg` command runners with timeouts, `wg show dump` parsing, keypair/PSK generation, blocklist ID filtering. `wg_quick_up` writes the applied config as snapshot `<WG_CONFIG_PATH>/.applied/<name>.conf` after a successful start; `wg_quick_down` runs against that snapshot, so the hooks that were applied are torn down even after the config was rewritten, and removes it only on success |
| `wireguard_stats.py` | Admin traffic and connection statistics from the TSDB |
| `wireguard_stats_country.py` | Traffic by country/ASN from conntrack snapshots + GeoLite2, with TTL cache |
| `wireguard_stats_geo.py` | Peer locations, enriched peer list, TSDB stats/retention/reset/maintenance, peer log deletion |
| `dns.py` | DNS/Unbound control: status, selftest, trend, start/stop/restart, config, blocklist sources/update, custom rules, query logs, top domains, upstream test, ad-blocker mode |
| `acme.py` | Lightweight ACME (Let's Encrypt) client and certificate request/renewal/challenge endpoints |
| `backup.py` | Backup v3 (.tar.gz with schema + config, optional range-limited `data/metrics/*.db` store copies listed in the manifest with size and SHA-256) download, validate, restore, schedule, HMAC and safe tar extraction; snapshot via `gillbates_sqlite_toolkit.backup_to`, validation via `check_connection`. Restore verifies every store file (checksum, integrity, schema fingerprint) before any live change and swaps them through `tsdb.swap_stores`; v2 archives restore without their JSONL metrics and the response says so |
| `speedtest.py` | Speedtest settings, run (with SSE stream), history, storage and retention; the runner and run guard come from `gillbates-speedtest` |
| `nodes.py` | Admin CRUD for remote nodes, token regeneration, restart, remote speedtest, `/enrollment-key` (GET) and `/enrollment-key/rotate` (POST); node FQDNs are checked with `is_unsafe_outbound_address` |
| `nodes_sync.py` | Node-facing endpoints (enroll, heartbeat, config, SSE events, metrics, command ack), not user auth. Auth is the bearer session secret alone; the client-cert fingerprint is only additionally enforced when an explicitly trusted mTLS proxy injects it (`WIREBUDDY_MTLS_PROXIES`, checked against the TCP peer in `scope["wb.socket_peer"]`), otherwise self-asserted fingerprint headers are ignored. Nodes send JSON metrics only (never series files); the master writes them into its own stores, so the wire format has no storage version |
| `access_settings.py` | Admin-only `/api/settings/access`: public URL and HTTPS-only sign-in, applied at the next start, env locks them (`utils/access_settings.py`) |
| `network_stats.py` | Host/WG interface throughput from `/sys/class/net` with history |
| `dashboard_layout.py` | Per-user dashboard layout GET/PUT/DELETE under `/api/dashboard` (PUT and DELETE 120/min); Pydantic contract + `_validate_dashboard_layout` (widget allowlist, bounds, duplicate/overflow 422, storage error 400), rows owned via `user["id"]` in `db/sqlite_dashboard.py` |
| `frontend_pages.py` | UI page routes (`/ui/...`; registered on the router owned by `frontend_shared.py`), `/api/system/status`, about/changelog data |
| `frontend_shared.py` | Shared frontend router primitives: context-aware Jinja templates, redirect helpers, GeoIP lookup, CSRF token, `require_user_or_redirect`/`require_admin_or_redirect`; owns the `router` that `main.py` mounts |
| `frontend_status.py` | Public status page (`/status`): DNS probe/leak indicators, client IP and geo resolution (an unparseable forwarded hop fails closed), last-speedtest card (stored last result first, speedtest series only without one), outbound IP probe via `gillbates-public-ip` |
| `sse.py` | Server-Sent Events formatting and queue fan-out helpers |
| `response.py` | `OkResponse`, `ok_response` common envelope |

## For AI Agents

### Working In This Directory
- Router prefixes are set in `app/main.py` (see `app/AGENTS.md`), not in the module.
- New WireGuard endpoints go in the matching `wireguard_*` module and are picked up by `wireguard.py`; keep static routes (e.g. `/interfaces/next-subnet`) before parameterised ones.
- Node-sync endpoints must not depend on user auth; user endpoints must use `get_current_user`/`require_admin`.
- Never log or return secrets (private keys, PSKs, api secrets) except in explicit reveal/download endpoints.

### Testing Requirements
- Add or extend tests in `/opt/wirebuddy/tests` and run `pytest` (e.g. `test_login_lockout.py`, `test_user_security.py`, `test_backup_schema_only.py`, `test_audit_hardening.py` cover this layer).
- Backup changes must keep the invariant: restore returns schema and configuration, and an empty or partial metrics part is an error.

### Common Patterns
- Endpoints wrap blocking DB/subprocess work with `asyncio.to_thread`/`run_in_threadpool` and short-lived DB connections.
- Responses use the `ok_response` envelope from `response.py`; errors are `HTTPException`.
- Mutating peer/interface endpoints regenerate configs/DNS tags and notify nodes.
- Cookie-auth requests are CSRF-protected by `app/middleware/csrf.py`.

## Dependencies

### Internal
- `app/db`, `app/models`, `app/dns`, `app/node`, `app/utils`, `app/tasks`, `app/templates`, `app/middleware`.

### External
- FastAPI, Pydantic, Jinja2, WireGuard tools (`wg`), iptables, qrcode, cryptography, httpx2, `gillbates-country-flags`, `gillbates-public-ip`, `gillbates-speedtest`, `gillbates-auth-toolkit` (TOTP secret, URI, QR, verification, recovery-code digests), `gillbates-sqlite-toolkit`, `gillbates-tsdb-sqlite` (store errors), GeoLite2 data (via `app/utils/geoip.py`).

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
