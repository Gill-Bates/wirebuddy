# Monitoring Configuration

WireBuddy's monitoring settings are split between **Settings → WireGuard**,
**Settings → Logs**, interface configuration, and environment paths.

## Enable Traffic Analysis

Use **Settings → WireGuard → Country Traffic Analysis** to enable or disable country
and ASN analysis. This controls conntrack-based geographic collection and the
Traffic page's analysis views.

Per-peer WireGuard counters and operational peer state remain part of normal
WireGuard management.

## Select Dashboard Interfaces

Each WireGuard interface has a **Show on Dashboard** option. WireBuddy also
tracks relevant host-network interfaces used by the dashboard network charts.
Historical network data is available through `/api/network/stats/history`.

## Host Conntrack Accounting

Country and ASN byte accounting requires the host kernel setting:

```bash
sudo sysctl -w net.netfilter.nf_conntrack_acct=1
```

Persist it on Debian/Ubuntu-like systems with:

```bash
echo "net.netfilter.nf_conntrack_acct = 1" | \
  sudo tee /etc/sysctl.d/99-wirebuddy-conntrack.conf
```

Verify:

```bash
cat /proc/sys/net/netfilter/nf_conntrack_acct
```

The value must be `1`. Without it, WireGuard traffic totals can still exist,
but country and ASN byte attribution is unavailable.

## Sampling

Current fixed scheduler intervals are:

| Metric | Interval |
|---|---:|
| WireGuard peer counters and handshakes | 30 seconds |
| Country and ASN conntrack counters | 30 seconds |
| Network-interface counters | 30 seconds |
| Metrics maintenance and retention | 6 hours, first run at startup |
| GeoIP update check | 7 days |

Sampling intervals are not configurable in the current UI or through supported
environment variables.

## Storage Paths

All persistent paths derive from `WIREBUDDY_DATA_DIR`:

```text
<data-dir>/
├── wirebuddy.db
├── metrics/
├── dns/
└── geolite2/
```

Metrics are stored in `metrics/`; do not edit these files while the application
is running. `wirebuddy.db` holds settings and peer connection metadata.

Metrics history recorded before 2.1.0 is not carried over, so charts start empty
after the update. The old `tsdb/` directory is no longer used; you can delete it
once you no longer need it.

## Retention

Manage retention under **Settings → Logs**, with the **Retention Period** slider
of each card.

| Card | Default | Choices |
|---|---:|---|
| Traffic Metrics | 7 days | 7, 30, 90, 180, 365 days |
| DNS Metrics | 7 days | No Logs, 7, 30, 90, 180, 365 days |
| Speedtest Metrics | 365 days | 7, 30, 90, 180, 365 days |

Only DNS data can be switched off with **No Logs**. An installation that had
selected it for speed tests before 2.1.0 now keeps them for one year.

WireBuddy removes expired data regularly. To delete data immediately, use
**Purge** on the Traffic, DNS, or Speedtest card. **Reset** on the
**Peer Metrics** card resets peer connection tracking.

## GeoIP Databases

City and ASN databases are downloaded shortly after startup when missing and
checked weekly; lookups use a new download without a restart. Default
locations are:

```text
<data-dir>/geolite2/GeoLite2-City.mmdb
<data-dir>/geolite2/GeoLite2-ASN.mmdb
```

Custom paths and download sources are documented under
[GeoIP environment variables](environment.md#geoip).

## Backups

Application backups can include metric history for a selected time range.
Configure scheduled backups under **Settings → Backup**; they run daily at
03:00 UTC, and a failed run is retried with backoff. Large
metric histories increase archive creation time and size. Backups created before
2.1.0 still restore, but their metrics are skipped and the restore message says
so.

For a cold filesystem backup:

```bash
docker compose --env-file .env -f docker/docker-compose.yml stop wirebuddy
tar -czf wirebuddy-data-backup.tar.gz docker/data/
docker compose --env-file .env -f docker/docker-compose.yml start wirebuddy
```

Keep the corresponding `WIREBUDDY_SECRET_KEY` with the recovery procedure.

## API Endpoints

Read endpoints:

```text
GET /api/wireguard/stats/traffic
GET /api/wireguard/stats/connections
GET /api/wireguard/stats/traffic-by-country
GET /api/wireguard/stats/traffic-by-asn
GET /api/wireguard/stats/tsdb
GET /api/wireguard/stats/peer-metrics
GET /api/network/stats
GET /api/network/stats/history
GET /api/wireguard/speedtest/history
GET /api/wireguard/speedtest/storage
```

Administrative maintenance endpoints:

```text
PATCH  /api/wireguard/stats/tsdb/retention
DELETE /api/wireguard/stats/tsdb
POST   /api/wireguard/stats/tsdb/maintenance
DELETE /api/wireguard/stats/peer-logs
PATCH  /api/wireguard/speedtest/storage/retention
DELETE /api/wireguard/speedtest/storage
```

DNS storage and retention are exposed through `/api/dns/config`,
`/api/dns/storage`, and `/api/dns/logs`. See
[API Endpoints](../api/endpoints.md) for the complete route list.

## External Monitoring

WireBuddy currently has no native Prometheus exporter, InfluxDB backend, or
alert manager. Integrations should consume authenticated REST endpoints and
the `/health`/`/ready` probes or ingest container logs.

## Troubleshooting

### No Historical Traffic

1. Confirm active peers have transferred data.
2. Inspect container logs for `TSDB_SAMPLE` or scheduler errors.
3. Verify the data volume is writable.

### `/health` Reports `degraded`

A metric store was corrupt at startup. WireBuddy moved the damaged file to
`<data-dir>/metrics-quarantine`, created an empty store, and started normally.
The history in that store is missing from the charts. Keep the quarantined file
if you want to examine it, and check the disk that holds the data directory.

### No Country or ASN Data

1. Enable traffic analysis under **Settings → WireGuard**.
2. Enable conntrack accounting on the host.
3. Confirm both GeoLite2 files exist and are non-empty.
4. Check logs for `COUNTRY_TRAFFIC` or `GEOIP` errors.

### Storage Growth

Reduce retention under **Settings → Logs**, then allow maintenance to run or
use the explicit purge controls. Review DNS raw-query retention separately from
traffic and speed-test history.

## Related

- [Monitoring and Analytics](../features/monitoring.md)
- [GeoIP and Maps](../features/geoip.md)
- [Environment Variables](environment.md)
