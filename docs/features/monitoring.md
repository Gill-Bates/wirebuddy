# Monitoring and Analytics

WireBuddy records WireGuard, network, GeoIP, DNS trend, and speed-test metrics
in an embedded metrics store on the data volume.

## Dashboard

The dashboard summarizes the current deployment with:

- interface and peer counts
- active peer state and recent activity
- aggregate WireGuard traffic
- current network-interface rates for interfaces selected for dashboard display
- latest and historical speed-test results
- GeoIP map and traffic summaries when traffic analysis is enabled

Values are refreshed by the UI from the authenticated API. A missing metric is
shown as unavailable rather than inferred from unrelated data.

The dashboard is a draggable, resizable grid. Select **Edit
dashboard** to enter edit mode, then move or resize tiles by dragging a tile's
header strip. **Edit widgets** adds or removes individual tiles, **Reset
layout** restores the factory default, and **Done** saves the arrangement. An
unsaved edit can be discarded with the Escape key. The layout is saved per user,
so each account keeps its own arrangement. On small screens (phones) the tiles stack in a fixed order and
layout editing is disabled.

## Traffic Page

The **Traffic** page provides:

- per-peer historical traffic charts for administrators
- country traffic totals
- ASN/provider traffic totals
- optional peer filtering
- ranges of 6 hours, 24 hours, 7, 30, 90, and 180 days, or 1 year

Traffic analysis must be enabled with **Settings → WireGuard → Country Traffic
Analysis**. Country and ASN accounting additionally requires host conntrack byte
accounting and the GeoLite2 databases.

The all-peer chart limits visual density on large installations; selecting a
single peer shows separate receive and transmit series.

The ASN table shows the AS number; the organization name is not stored with
the traffic history and appears as `Unknown`. The per-peer breakdown per ASN is
kept for the 25 busiest ASNs of each 30-second sample.

## Collection Intervals

WireBuddy samples every 30 seconds:

- WireGuard peer transfer counters and handshakes
- conntrack traffic grouped by country and ASN
- selected network-interface counters

Data older than the retention period is removed every six hours. GeoIP database
updates are checked weekly. These intervals cannot be configured.

## Storage and Retention

Metrics are stored below `<WIREBUDDY_DATA_DIR>/metrics/`. Raw DNS query files live
below `<WIREBUDDY_DATA_DIR>/dns/`.

Administrators manage retention under **Settings → Logs**:

| Data | Default | Available values |
|---|---:|---|
| Traffic metrics | 7 days | 7, 30, 90, 180, 365 days |
| DNS logs/metrics | 7 days | No Logs, 7, 30, 90, 180, 365 days |
| Speed-test history | 365 days | 7, 30, 90, 180, 365 days |

The same page shows storage paths and sizes and provides explicit purge/reset
actions for traffic, DNS, peer connection, and speed-test data.

Setting DNS retention to **No Logs** removes or suppresses the corresponding retained history; it does
not disable unrelated WireGuard operation.

## Remote Nodes

Nodes queue peer traffic and handshake metrics locally until the master confirms
them, so short outages do not lose data. Dashboard and traffic
views aggregate local and node data where supported.

## API Access

Current monitoring endpoints include:

- `GET /api/wireguard/stats/traffic`
- `GET /api/wireguard/stats/connections`
- `GET /api/wireguard/stats/traffic-by-country`
- `GET /api/wireguard/stats/traffic-by-asn`
- `GET /api/wireguard/stats/peer-locations`
- `GET /api/wireguard/stats/peers-enriched`
- `GET /api/wireguard/stats/tsdb`
- `GET /api/wireguard/stats/peer-metrics`
- `GET /api/network/stats`
- `GET /api/network/stats/history`
- `GET /api/wireguard/speedtest/history`

Retention and purge endpoints are listed in [API Endpoints](../api/endpoints.md).
There is no `/api/metrics/*` family in the current release.

## Export and Integrations

The current UI does not provide general CSV/JSON traffic export, a Prometheus
exporter, Grafana dashboards, InfluxDB storage, or built-in alerting. Use the
authenticated REST endpoints for custom integrations and forward application
logs to an external monitoring platform for alerts.

## Troubleshooting

If traffic history is empty:

1. Confirm **Settings → WireGuard → Country Traffic Analysis** is enabled.
2. Confirm interfaces and peers are active and transferring data.
3. Verify `net.netfilter.nf_conntrack_acct=1` for country/ASN data.
4. Review `/ready` and container logs for scheduler or metrics store errors.

### Corrupt Metric Files

If a metrics database file is damaged at startup, WireBuddy moves it to
`<WIREBUDDY_DATA_DIR>/metrics-quarantine/` and starts an empty one. The affected
history no longer appears in the charts, and `/health` reports `degraded` until
the next restart. The log entry starts with `TSDB_OPEN`. A file that WireBuddy
cannot open for another reason stays unchanged, and `/health` reports `degraded`
while that is the case. Restore the history from a
[backup](backup.md) that includes metrics. A restore replaces the configuration
too.

## Related

- [Monitoring Configuration](../configuration/monitoring.md)
- [GeoIP and Maps](geoip.md)
- [Speed Test](speedtest.md)
- [API Endpoints](../api/endpoints.md)
