<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-12-13 -->

# db

## Purpose
Persistence layer: SQLite access split into `sqlite_*.py` modules by domain, plus `tsdb.py`, the file-based JSONL time-series database for peer metrics, speedtests and DNS query logs.

## Key Files
| File | Description |
|------|-------------|
| `sqlite_runtime.py` | Connection factory, per-thread connections, `db_call()`/`db_call_or()` one-shot call wrappers, datetime adapters, WAL checkpoint, `transaction()` context manager with savepoints |
| `sqlite_schema.py` | `init_schema` (tables: users, dashboard_layouts, passkeys, passkey_challenges, auth_tokens, settings, schema_version, login_attempts, peers, interfaces, nodes, node_commands, node_interfaces), migrations (including `_migrate_interface_hooks_auto`, which sets `hooks_auto` for hooks that exactly match the generated defaults), default settings, `ensure_default_admin` (first boot only: password from `_generate_pronounceable_password` (6 letters + 2 digits + 1 special character), `must_change_password=1`, printed once to stdout by `_print_bootstrap_credentials`; never logged and never written to a file) |
| `sqlite_settings.py` | Key/value settings, typed helpers (bool/JSON/retention), validation, missing-setting recovery, blocklist and DNS upstream settings |
| `sqlite_dashboard.py` | Per-user dashboard layout in the `dashboard_layouts` table (one row per widget, CHECK bounds, FK cascade to users): get/set (atomic replace)/delete plus the one-time migration of legacy `dashboard_layout:user:<id>` settings keys (run from `_run_migrations`; invalid/orphaned blobs are logged and dropped) |
| `sqlite_users.py` | User CRUD, OTP secret encryption, recovery codes, auth method, passkey onboarding, last-admin protection |
| `sqlite_auth.py` | Auth token lifecycle and login-attempt lockout policy |
| `sqlite_passkeys.py` | WebAuthn credential rows and challenge store |
| `sqlite_interfaces.py` | WireGuard interface CRUD with validation, including the `hooks_auto` flag (generated versus user-supplied hooks) |
| `sqlite_peers.py` | Peer reads, pagination, last-seen/cumulative transfer updates, IP allocation |
| `sqlite_peers_mutations.py` | Peer create/update/delete with validation and secret encryption |
| `sqlite_nodes.py` | Node CRUD, enrollment, secret rotation, heartbeat, tunnel peer, per-interface node keypairs (`create_node_interface`/`delete_node_interfaces`), metric sequence tracking |
| `tsdb.py` | JSONL TSDB: `MetricPoint`, append/query, read-write and file locks, rotation/gzip archives, retention pruning, legacy layout migration |

## For AI Agents

### Working In This Directory
- Functions take a `sqlite3.Connection` (or use `sqlite_runtime`); do not open ad-hoc connections elsewhere.
- Schema changes need an idempotent step in `_run_migrations` in `sqlite_schema.py`; backup/restore (`app/api/backup.py`) must remain compatible.
- `tsdb.py` is synchronous and Unix-only (`fcntl`); call it from async code via `asyncio.to_thread`.

### Testing Requirements
- `pytest` in `/opt/wirebuddy/tests` (`test_node_db.py`, `test_login_lockout.py`, `test_user_security.py`, `test_backup_schema_only.py`).
- Use temporary SQLite files/directories; never touch `data/`.

### Common Patterns
- Writes go through `transaction()`; secrets (private keys, PSKs, OTP secrets) are encrypted with `app/utils/vault.py` before storage.
- Validation helpers (`_validate_*`) raise `ValueError` before any SQL runs.
- Parameterised SQL only; column additions use `_add_column_if_missing`.

## Dependencies

### Internal
- `app/utils` (vault, crypto, config, time, coerce), `app/node/events.py` (`NodeCommandType`), `app/dns/unbound_constants.py` (lazy import of `app.dns.constants` in `sqlite_settings.py`).

### External
- sqlite3, cryptography, stdlib `fcntl`, `gzip`.

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
