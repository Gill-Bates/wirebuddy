---
title: Backup & Restore
---

# Backup & Restore

WireBuddy creates HMAC-signed backups of its configuration (optionally with metrics history) and restores them from the UI.

## Overview

The backup module covers:

- Manual backups, created and downloaded on demand.
- Scheduled backups, daily at 03:00 UTC.
- Restore from any backup after HMAC verification.
- Retention of 1, 7, 14, 21, or 30 days.
- Content: settings only, or settings plus 7 days up to 1 year of metrics history.
- A warning when disk space is low.

## What's Included

Each backup contains a signed `.tar.gz` with the following structure:

| Archive Path | Description |
|---|---|
| `backup.json` | Manifest with format version, timestamp, options, and metrics file checksums |
| `data/schema.sql` | SQLite DDL (all tables, indexes, views, triggers) |
| `data/data.sql` | INSERT statements for all configuration tables |
| `data/metrics/` | Metrics history limited to the selected range — **only when a metrics range is selected** |

**Configuration tables** captured in `data/data.sql`:
`users`, `dashboard_layouts`, `passkeys`, `settings`, `interfaces`, `peers`, `nodes`, `node_interfaces`, `schema_version`

!!! note "Excluded Data"
    Ephemeral tables (`auth_tokens`, `passkey_challenges`, `login_attempts`, `node_commands`) are excluded — they contain runtime-only state that would be stale after a restore.
    GeoIP databases (GeoLite2) are also not included; they are re-downloaded on startup. Let's Encrypt certificate files under `data/certs/` are not included either.

!!! info "Backup Format"
    Backups are stored as `.tar.gz` archives with an HMAC signature embedded in the filename for integrity verification.

    Filename format: `wirebuddy_backup_YYYYMMDD_HHMMSS_<hmac>.tar.gz`

## Backup Content

The **Backup content** selector (available in both the Download Backup and Scheduled Backups cards) controls what data is included:

| Option | Description |
|---|---|
| **Settings only** | Schema + configuration data only. Smallest archive, fastest. |
| **+ Metrics: last 7 days** | Adds metrics from the past 7 days |
| **+ Metrics: last 30 days** | Adds metrics from the past 30 days |
| **+ Metrics: last 90 days** | Adds metrics from the past 90 days |
| **+ Metrics: last 180 days** | Adds metrics from the past 180 days |
| **+ Metrics: last 1 year** | Adds metrics from the past year |

!!! tip
    Selecting a range longer than your configured metrics retention yields only what is still on disk — the backup is never padded with empty data.

## Manual Backup

### Creating a Backup

**Navigate to:** Settings → Backup

1. Click **Create & Download Backup**
2. The backup is generated and downloaded automatically
3. Store the `.tar.gz` file in a secure location

The backup filename includes a timestamp and HMAC: `wirebuddy_backup_20260323_145230_0123456789abcdef0123456789abcdef.tar.gz`. The restore accepts only this name pattern, so do not rename the file.

### Backup Statistics

The backup card displays:

- **Last Backup** - Timestamp of the most recent backup (manual or scheduled)
- **Stored Backups** - Number of scheduled backups on the server
- **Total Backup Size** - Total size of all stored backups

## Scheduled Backups

### Enabling Automatic Backups

**Navigate to:** Settings → Backup → Scheduled Backups

1. Toggle **Daily Backups (03:00 UTC)** on
2. Use the **Retention Period** slider to choose how long to keep backups:
   - 1 day, 7 days, 14 days, 21 days, or 30 days
3. Backups run automatically every night at 03:00 UTC

!!! tip "Time zone"
    All schedules use UTC. WireBuddy does not read the `TZ` variable.

### Retention Policy

- Scheduled backups are stored in `data/backup/`
- Backups older than the configured retention period are automatically deleted
- **Immediate cleanup:** When you reduce the retention period (e.g., from 30 to 7 days), old backups are deleted immediately
- Manual downloads are not affected by retention

### Disk Space Monitoring

WireBuddy monitors available disk space and displays a warning when:

- Less than 500MB free space remains
- Free space is less than 2× the current backup size

!!! tip "Offsite Backups"
    Scheduled backups remain on the server. For disaster recovery, periodically download manual backups and store them offsite.

## Restoring a Backup

!!! danger "Destructive Operation"
    Restoring a backup **overwrites all current configuration** including peers, users, interfaces, settings, and DNS rules. The application will restart automatically after restore.

### Restore Process

**Navigate to:** Settings → Backup → Restore (Danger Zone)

1. Click **Choose File** and select your backup file (`.tar.gz`)
2. Click **Restore Backup**
3. Enter your **admin password** to confirm
4. WireBuddy validates the backup's HMAC signature and, if it is valid, restores it
5. Wait for the application to restart

Uploads are limited to 1 GiB; a reverse proxy in front of WireBuddy must accept request bodies of that size.

!!! note "Backups from before 2.1.0"
    Metrics history in backups created before version 2.1.0 is not restored. The restore still succeeds and reports this; settings, users, peers and the other configuration are restored as usual.

### Restore Verification

WireBuddy performs several safety checks during restore:

- **HMAC Verification** - Checks that the backup was signed with a key derived from the configured `WIREBUDDY_SECRET_KEY`
- **Format Check** - Only archives with a `backup.json` manifest from WireBuddy 2.0 or newer are accepted
- **Metrics Check** - Metrics in a backup are verified (checksum and integrity) before anything is replaced; a damaged, empty or incomplete metrics part rejects the restore without changes
- **Consistency Check** - Archives whose data violates foreign keys are rejected
- **Archive Integrity** - Validates the tar.gz structure
- **Path Traversal Protection** - Prevents malicious file extraction outside data directory

!!! warning "Secret Key Compatibility"
    Backups are signed from `WIREBUDDY_SECRET_KEY`, so they can be restored on a replacement WireBuddy installation configured with the same secret key.
    Backups signed with the legacy per-instance backup key, and archives without a `backup.json` manifest, are rejected.

### Automatic Rollback

If the restore fails mid-process, WireBuddy attempts to roll back to the previous state to prevent data loss.

## API Endpoints

For automation and scripting, the backup functionality is available via REST API:

### Get Backup Settings

```http
GET /api/backup/settings
```

Returns current backup configuration and statistics.

**Response:**
```json
{
  "scheduled_enabled": true,
  "last_backup_at": "2026-03-23T14:52:30.123456",
  "backup_count": 12,
  "retention_days": 30,
  "backup_size_bytes": 52428800,
  "disk_free_bytes": 10737418240,
  "disk_warning": false,
  "include_tsdb_metrics": true,
  "tsdb_range": "30d"
}
```

### Update Backup Settings

```http
PATCH /api/backup/settings
Content-Type: application/json

{
  "scheduled_enabled": true,
  "retention_days": 14,
  "include_tsdb_metrics": true,
  "tsdb_range": "30d"
}
```

Valid `retention_days` values: `1`, `7`, `14`, `21`, `30`

Valid `tsdb_range` values: `"7d"`, `"30d"`, `"90d"`, `"180d"`, `"1y"`

Set `include_tsdb_metrics: false` to create settings-only backups (equivalent to "Settings only" in the UI).

### Create & Download Backup

```http
POST /api/backup/download
```

Returns the backup archive as a streaming response with `Content-Disposition` header.

### Validate Backup

```http
POST /api/backup/validate
Content-Type: multipart/form-data

file: <backup.tar.gz>
```

Checks the file name and HMAC signature without restoring. It does not check the archive content.

### Restore Backup

```http
POST /api/backup/restore
Content-Type: multipart/form-data

file: <backup.tar.gz>
password: <admin_password>
```

Requires admin password for confirmation. The application will restart after successful restore.

### List and Delete Scheduled Backups

```http
GET /api/backup/list
DELETE /api/backup/scheduled/{filename}
```

`GET` lists the scheduled backups stored on the server (filename, size, creation time); `DELETE` removes one of them by its filename.

!!! note "Admin Required"
    All backup endpoints require admin authentication.

## Troubleshooting

### Disk Space Warning

If you see the "Low disk space" warning:

1. Delete old manual backups from your local machine
2. Reduce the retention period using the slider
3. Free up disk space on the server
4. Check that the backup directory isn't filling up with other files

### Backup Creation Fails

- **Disk Space** - Keep at least 100 MB free space in the data directory
- **Database Lock** - If another process holds a write lock, wait and retry
- **Permissions** - The data directory must be writable by the WireBuddy process

### Restore Fails with HMAC Mismatch

The backup signature does not match the `WIREBUDDY_SECRET_KEY` configured on this
instance. Backups are signed with a key derived from that value, so a mismatch
means the key differs from the one in use when the backup was created.

**Solutions:**

1. Configure the target instance with the same `WIREBUDDY_SECRET_KEY` that
   produced the backup. This is also what makes migration to a replacement
   installation work.
2. Check that the archive was not modified after download — the HMAC covers the
   whole file, and the signature is embedded in the filename.
3. A backup signed with the legacy per-instance backup key cannot be restored;
   create a new backup on the source instance instead.

!!! warning "Do not work around it"
    A restore that fails verification must not be forced. Restoring an unverified
    archive would apply unauthenticated configuration, including keys and user
    records.

### Application Doesn't Restart After Restore

If the auto-restart fails:

```bash
# Docker
docker restart wirebuddy

# Systemd
sudo systemctl restart wirebuddy
```

## Best Practices

1. **Regular Downloads** - Download manual backups weekly and store offsite
2. **Test Restores** - Periodically verify backups work in a test environment
3. **Before Updates** - Always create a backup before upgrading WireBuddy
4. **Secure Storage** - Backups contain sensitive data (private keys, passwords) - encrypt at rest
