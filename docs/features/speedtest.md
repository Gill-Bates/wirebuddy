# Speed Test

WireBuddy includes an integrated bandwidth speed test powered by [librespeed-cli](https://github.com/librespeed/speedtest-cli) for measuring your server's download and upload performance.

## Overview

The speed test provides:

- **Download speed:** Multi-stream download measurement in Mbit/s
- **Upload speed:** Multi-stream upload measurement in Mbit/s
- **RTT latency:** Round-trip time to server in milliseconds
- **Jitter:** Network stability measurement in milliseconds
- **Automatic server selection:** librespeed-cli picks the nearest server by ping RTT

## How It Works

WireBuddy executes `librespeed-cli --json-stream` as a subprocess and reads its event stream. The CLI handles server selection, download/upload measurement, and latency probing internally.

**Progress phases (real progress from the CLI):**
1. **Server selection** (10-25%) — Selecting nearest server by ping RTT
2. **Ping** (25%) — Latency measurement
3. **Download test** (30-65%) — Multi-stream download measurement with live rate
4. **Upload test** (65-95%) — Multi-stream upload measurement with live rate
5. **Complete** (100%) — Results parsed and displayed

A binary without `--json-stream` runs with `--json` instead. It prints its result only at the end, so progress is a time-based estimate and the `ping` phase is skipped.

### Default Parameters

| Parameter | Value | Description |
|-----------|-------|-------------|
| `--concurrent` | 4 | Parallel streams for link saturation |
| `--duration` | 8 s | Per-direction measurement window |
| `--upload-size` | 4096 KiB | Upload payload size (default 1 MiB is too small) |
| `--secure` | yes | Forces HTTPS to avoid ISP caching/proxies |
| `--no-icmp` | yes | Avoids ICMP issues in containers |
| `--timeout` | 30 s | HTTP timeout (allows slow TLS handshakes) |

### Server Selection

librespeed-cli automatically selects the LibreSpeed server with the lowest ping RTT from its [public server list](https://github.com/librespeed/speedtest-cli/wiki/Servers). The measurement reflects the connection from the server's location.

## Configuration

### Enabling Speed Test

**Navigate to:** Settings → General → Speedtest

| Setting | Description | Default |
|---------|-------------|---------|
| Scheduled | Enable/disable nightly speed tests | Disabled |

Server selection is automatic — no manual configuration needed.

## Scheduled Tests

When enabled, WireBuddy runs a speed test automatically every night:

- **Window:** 02:00 – 04:00 UTC
- **Execution model:** The scheduler waits for the nightly window and then runs the test if scheduled speed tests are enabled
- **No peer gating:** Active WireGuard peers do not block or defer the nightly run
- **Cross-process lease:** Concurrent runs are prevented so manual and scheduled tests do not overlap

If the scheduler reaches the nightly window while speed tests are enabled, the run is attempted regardless of current peer activity. Failed runs are still recorded so the UI can surface the failure instead of silently retrying on the next scheduler tick.

## Running a Speed Test

### Via Web UI

1. Navigate to **Settings → General → Speedtest**
2. Click **Run Now**
3. Watch progress via SSE streaming:
   - Progress bar follows the measurement, with the live rate in Mbit/s during download and upload
   - Final results appear when test completes
4. Results are stored and available in the history chart

### Via API

**Start the test and obtain a stream ID:**

```bash
curl -X POST https://vpn.example.com/api/wireguard/speedtest/run \
  -H "Authorization: Bearer YOUR_TOKEN"
```

The response contains `data.stream_id`. Open the corresponding SSE stream:

```bash
curl -N https://vpn.example.com/api/wireguard/speedtest/run/stream/STREAM_ID \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**SSE events:**

```text
event: progress
data: {"phase": "init", "progress": 0.0, "message": "Starting librespeed-cli…"}

event: progress
data: {"phase": "server_select", "progress": 0.1, "message": "Selecting fastest server…"}

event: progress
data: {"phase": "download", "progress": 0.475, "message": "Running download test… 212.40 Mbit/s", "detail": {"mbps": 212.4, "seconds": 4.0}}

event: result
data: {"status": "ok", "server": "Nuremberg, Germany (Hetzner)", "server_url": "https://speed.example.de/", "country_code": "de", "download_mbit": 248.5, "upload_mbit": 47.8, "rtt_ms": 23.1, "jitter_ms": 1.6, "stored": true}
```

### Cooldown

A 30-second cooldown after a successful test prevents rapid consecutive tests. Attempting to run during cooldown returns HTTP 429; a failed test starts no cooldown.

## History & Storage

### Viewing History

**Navigate to:** Dashboard → Speedtest chart

The dashboard speedtest chart includes:

- **Time range filter:** Select from 7d, 30d, 90d, 180d, or 1y
- **Node filter:** View results from the Master, All Nodes, or a single node
- **Multi-node view:** When "All Nodes" is selected, each node is shown with separate download (solid line) and upload (dashed line) series

**Available time ranges:**

| Range | Description |
|-------|-------------|
| **7 d** | Last 7 days (default) |
| **30 d** | Last 30 days |
| **90 d** | Last 90 days |
| **180 d** | Last 180 days |
| **1 y** | Last year |

Or via API:

```bash
curl https://vpn.example.com/api/wireguard/speedtest/history?range_key=7d \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Time ranges:** `6h`, `24h`, `7d`, `30d`, `90d`, `180d`, `y1`

### Data Retention

Configure under **Settings → Logs → Speedtest Metrics → Retention Period**, or via the storage/retention API endpoint.

| Setting | Value |
|---|---|
| **Retention options** | 0 (No Logs: results are pruned after one day), 7, 30, 90, 180, 365 days |
| **Default** | 365 days |

### Storage Management

**Get storage stats:**

```bash
curl https://vpn.example.com/api/wireguard/speedtest/storage \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Purge all data:**

```bash
curl -X DELETE https://vpn.example.com/api/wireguard/speedtest/storage \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## Troubleshooting

### "librespeed-cli not found in trusted locations"

The Docker image ships the upstream [librespeed-cli](https://github.com/librespeed/speedtest-cli) release in `/usr/local/bin/librespeed-cli`. Check the binary and its version:

```bash
docker exec wirebuddy librespeed-cli --version
```

The version also appears as "LibreSpeed CLI" under Application Details on the About page. WireBuddy only runs the binary from `/usr/bin/librespeed-cli` or `/usr/local/bin/librespeed-cli`, not from elsewhere in `$PATH`, and ignores a binary that is group- or world-writable. Check both conditions:

```bash
ls -l /usr/bin/librespeed-cli /usr/local/bin/librespeed-cli
```

### Low or inconsistent results

- **Bufferbloat:** Consumer routers often have poor QoS, causing variable results
- **ISP throttling:** Some ISPs throttle speedtest traffic
- **Container networking:** If running in Docker, give the container direct network access (host networking recommended)

### Test fails with timeout

Check outbound HTTPS connectivity from the server. LibreSpeed servers use HTTPS (`--secure` flag).

## API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/wireguard/speedtest/settings` | GET | Get settings |
| `/api/wireguard/speedtest/settings` | PATCH | Update settings (admin) |
| `/api/wireguard/speedtest/run` | POST | Trigger test (admin) |
| `/api/wireguard/speedtest/run/stream/{stream_id}` | GET | Stream progress for a started test (admin) |
| `/api/wireguard/speedtest/history` | GET | Get historical results |
| `/api/wireguard/speedtest/nodes` | GET | List master and nodes with their latest result |
| `/api/wireguard/speedtest/storage` | GET | Get storage stats |
| `/api/wireguard/speedtest/storage/retention` | PATCH | Update retention (admin) |
| `/api/wireguard/speedtest/storage` | DELETE | Purge all data (admin) |
