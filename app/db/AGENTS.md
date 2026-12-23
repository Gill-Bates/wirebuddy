<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-21 | Updated: 2026-12-22 -->

# db

## Purpose
Persistence layer: SQLite access split into `sqlite_*.py` modules by domain, plus `tsdb.py`, the time-series facade over `gillbates-tsdb-sqlite` for peer, network, country/ASN, speedtest and DNS metrics.

## Key Files
| File | Description |
|------|-------------|
| `sqlite_runtime.py` | Connection factory, per-thread connections, `db_call()`/`db_call_or()` one-shot call wrappers, datetime adapters, WAL checkpoint (stays on plain `sqlite3`: the toolkit has no `detect_types`, no RESTART/PASSIVE mode and no 0700 data-directory policy), `transaction()` context manager with savepoints |
| `sqlite_schema.py` | `init_schema` (tables: users, dashboard_layouts, passkeys, passkey_challenges, auth_tokens, settings, schema_version, login_attempts, peers, interfaces, nodes, node_commands, node_interfaces), migrations (including `_migrate_interface_hooks_auto`, which sets `hooks_auto` for hooks that exactly match the generated defaults), default settings, `ensure_default_admin` (first boot only: password from `_generate_pronounceable_password` (6 letters + 2 digits + 1 special character), `must_change_password=1`, printed once to stdout by `_print_bootstrap_credentials`; never logged and never written to a file) |
| `sqlite_settings.py` | Key/value settings, typed helpers (bool/JSON/retention), validation, missing-setting recovery, blocklist and DNS upstream settings |
| `sqlite_dashboard.py` | Per-user dashboard layout in the `dashboard_layouts` table (one row per widget, CHECK bounds, FK cascade to users): get/set (atomic replace)/delete plus the one-time migration of legacy `dashboard_layout:user:<id>` settings keys (run from `_run_migrations`; invalid/orphaned blobs are logged and dropped) |
| `sqlite_users.py` | User CRUD, OTP secret encryption, recovery-code storage (keyed envelope, see `utils/recovery_codes.py`; `get_enabled_otp_recovery_sets` serves the format check of the Users page, the list view itself omits digests), auth method, passkey onboarding, last-admin protection |
| `sqlite_auth.py` | Auth token lifecycle and login-attempt lockout policy |
| `sqlite_passkeys.py` | WebAuthn credential rows and challenge store |
| `sqlite_interfaces.py` | WireGuard interface CRUD with validation, including the `hooks_auto` flag (generated versus user-supplied hooks) |
| `sqlite_peers.py` | Peer reads, pagination, last-seen/cumulative transfer updates, IP allocation |
| `sqlite_peers_mutations.py` | Peer create/update/delete with validation and secret encryption |
| `sqlite_nodes.py` | Node CRUD, enrollment, secret rotation, heartbeat, tunnel peer, per-interface node keypairs (`create_node_interface`/`delete_node_interfaces`), metric sequence tracking |
| `geo_series.py` | Country/ASN traffic as GAUGE series in the metrics store (`geo|asn/<key>/<rx|tx>`, `.../peer/<percent-encoded peer>/<rx|tx>`): `write_sample` stores one conntrack delta sample in a single transaction (by-peer series only for the `ASN_PEER_TOP_N` busiest ASNs; no new series beyond `MAX_SERIES_PER_PREFIX` per prefix), `read_window` sums a time window per key and peer. ASN names are not stored |
| `speedtest_series.py` | Speedtest results as numeric GAUGE series `speedtest/<master\|node_id>/<download_mbit\|upload_mbit\|rtt_ms\|jitter_ms\|server_asn>` in the speedtest store: `write_result`, `list_sources`, `read_history` (history entries with `status`, `ts`, and `node_id` for nodes), `latest`, `latest_by_source`, `storage_stats`, `delete_all`. Text fields (server, TLS, country) live only in the stored last-result settings |
| `tsdb.py` | Facade over `gillbates-tsdb-sqlite`: four store files (`metrics`, `network`, `speedtest`, `dns` `.db`) in `Config.tsdb_dir` (`data/metrics`), `open_all`/`close_all` lifecycle (`open_all` renames corrupt stores into `data/metrics-quarantine` and recreates them, leaves any other rejected file in place, and returns the degraded stores), series-name builders, `write_points`/`write_many`/`read_points`, `maintain` (flush, retention per `RetentionPlan`; the network store is fixed at 7 days), `get_db_stats`, `reset_all`, backup helpers `export_store_range`, `verify_store_file`, `swap_stores`. Old JSONL files in `data/tsdb` are never read, written or deleted |

## For AI Agents

### Working In This Directory
- Functions take a `sqlite3.Connection` (or use `sqlite_runtime`); do not open ad-hoc connections elsewhere.
- Schema changes need an idempotent step in `_run_migrations` in `sqlite_schema.py`; backup/restore (`app/api/backup.py`) must remain compatible.
- `tsdb.py` is synchronous (no async API in the library); call it from async code via `asyncio.to_thread`. Series are `/`-separated names built with `series_name`; a series has a fixed kind (gauge or counter) and float values only; a write below the retention floor is dropped and logged.

### Testing Requirements
- `pytest` in `/opt/wirebuddy/tests` (`test_node_db.py`, `test_login_lockout.py`, `test_user_security.py`, `test_backup_schema_only.py`, `test_tsdb_store.py`, `test_traffic_truncation.py`, `test_retention_options.py`).
- Use temporary SQLite files/directories; never touch `data/`.

### Common Patterns
- Writes go through `transaction()`; secrets (private keys, PSKs, OTP secrets) are encrypted with `app/utils/vault.py` before storage.
- Validation helpers (`_validate_*`) raise `ValueError` before any SQL runs.
- Parameterised SQL only; column additions use `_add_column_if_missing`.

## Dependencies

### Internal
- `app/utils` (vault, crypto, config, time, coerce, wireguard_hooks), `app/node/events.py` (`NodeCommandType`), `app/dns/unbound_constants.py` (lazy import of `app.dns.constants` in `sqlite_settings.py`).

### External
- sqlite3, `gillbates-sqlite-toolkit` (read-only recovery-candidate connections in `sqlite_settings.py`; `tsdb.py` catches `SqliteToolkitError`), `gillbates-tsdb-sqlite` (time-series stores), `gillbates-auth-toolkit` (challenge TTL), cryptography.

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
