# DNS Configuration

Advanced DNS configuration options in WireBuddy.

## DNS Resolver Settings

### Upstream DNS Servers

Configure upstream DNS-over-TLS servers:

**Settings → DNS → DNS Resolver**

Format: `IP@PORT#HOSTNAME`, up to 20 servers.

```text
1.1.1.1@853#cloudflare-dns.com
9.9.9.9@853#dns.quad9.net
```

By default, WireBuddy uses Cloudflare, Quad9, UncensoredDNS
(`91.239.100.100@853#anycast.censurfridns.dk`), NextDNS
(`45.90.28.0@853#dns.nextdns.io`), and Mullvad
(`194.242.2.2@853#dns.mullvad.net`). Each of these providers can receive your
DNS queries, so remove the ones you do not want.

| Component | Description |
|-----------|-------------|
| `IP` | Server IP address (IPv4 or IPv6) |
| `PORT` | TLS port (typically 853) |
| `HOSTNAME` | TLS hostname for certificate verification |

### Popular Upstream Providers

??? example "Cloudflare DNS"
    ```text
    1.1.1.1@853#cloudflare-dns.com
    1.0.0.1@853#cloudflare-dns.com
    ```
    Privacy-focused, fast global network.

??? example "Quad9"
    ```text
    9.9.9.9@853#dns.quad9.net
    149.112.112.112@853#dns.quad9.net
    ```
    Security-focused with malware blocking.

??? example "AdGuard DNS"
    ```text
    94.140.14.14@853#dns.adguard.com
    94.140.15.15@853#dns.adguard.com
    ```
    Ad-blocking at the DNS level.

??? example "Google DNS"
    ```text
    8.8.8.8@853#dns.google
    8.8.4.4@853#dns.google
    ```
    High availability and performance.

### Validate Servers

Before saving, use the **Validate** button to test:

- TLS connectivity
- Certificate verification
- DNS response validation

## Blocklists

### Available Blocklists

WireBuddy includes four pre-configured blocklists:

| ID | Name | Level | Description |
|----|------|-------|-------------|
| `ads` | StevenBlack | Moderate | Unified hosts (ads, malware, trackers) |
| `adguard` | AdGuard DNS filter | Balanced | Curated filter (ads, trackers, phishing) |
| `hagezi` | HaGeZi Pro | Extreme | Aggressive blocking - may cause false positives |
| `porn` | StevenBlack Adult | 18+ | Adult content blocking |

### Default Configuration

- New installations have **StevenBlack** enabled by default
- Adult and Extreme blocklists are disabled by default

### Blocklist Sources

Blocklists are downloaded from trusted sources:

- StevenBlack: `github.com/StevenBlack/hosts`
- AdGuard: `adguardteam.github.io/HostlistsRegistry`
- HaGeZi: `github.com/hagezi/dns-blocklists`

## Custom Rules

### AdGuard Syntax

Custom rules use AdGuard filter syntax:

```adblock
! Block domain and subdomains
||example.com^

! Allow (whitelist) - overrides blocklists
@@||safe.example.com^

! Wildcard blocking
||ads*.example.com^
||tracking-*.cdn.com^

! Regex matching (substring, case-insensitive)
/analytics[0-9]+\.js/

! Comments
! This is a comment
# This is also a comment
```

### Per-Client Rules

Apply rules to specific clients by appending an IP/CIDR scope to each rule:

```adblock
! John's Phone
||facebook.com^$client=10.13.13.2/32
||instagram.com^$client=10.13.13.2/32
||tiktok.com^$client=10.13.13.2/32

! Work Laptop
@@||corporate-analytics.work.com^$client=10.13.13.3/32
```

### Rule Priority

1. **Allow rules always win** - `@@||domain^` overrides any block
2. Custom rules override blocklist entries
3. More specific rules (exact domain) don't override less specific (wildcard)

!!! warning "Wildcard and regex block rules are log-only"
    Exact-domain block rules are enforced by the resolver. Wildcard and regex
    **block** rules, and wildcard or regex rules with `$client=`, only mark
    matching queries in the query log; the domains still resolve. Global
    wildcard and regex **allow** rules do lift matching blocklist entries.

### Maximum Size

Custom rules text is limited to 100 KB.

### Regex Limits

Regex rules that could stall DNS processing through catastrophic backtracking
are rejected: nested quantifiers, quantified alternation, and more than 3
unbounded or 8 repetition operators in total.

## Dual-Stack Configuration

### IPv4 and IPv6 Support

WireBuddy's DNS resolver (Unbound) is fully dual-stack capable, supporting both IPv4 and IPv6 queries.

### Upstream Server Configuration

Specify both IPv4 and IPv6 upstream servers:

```text
1.1.1.1@853#cloudflare-dns.com
2606:4700:4700::1111@853#cloudflare-dns.com
```

### Interface Dual-Stack

Configure WireGuard interfaces with both IPv4 and IPv6:

**Settings → WireGuard → Interfaces → [Interface Name]**

```text
IPv4 Address: 10.13.13.1/24
IPv6 Address: fd13:13:13::1/64
```

The resolver then listens on both gateway addresses of that interface.

### Client Dual-Stack

Peers on a dual-stack interface receive both addresses in the generated client
configuration — the tunnel addresses under `[Interface]`, the routes under
`[Peer]`:

```ini
[Interface]
Address = 10.13.13.2/32, fd13:13:13::2/128
DNS = 10.13.13.1, fd13:13:13::1

[Peer]
AllowedIPs = 0.0.0.0/0, ::/0
```

Leave the interface's IPv6 field empty if the host does not route IPv6; peers are
then IPv4-only.

## DNSSEC Configuration

### Enable DNSSEC

**Settings → DNS → DNS Resolver → DNSSEC Toggle**

DNSSEC validates DNS responses cryptographically, protecting against:

- DNS spoofing
- Cache poisoning
- Man-in-the-middle attacks

### Requirements

DNSSEC requires the root trust anchor file:

```text
/var/lib/unbound/root.key
```

If this file is missing, the DNSSEC toggle will be disabled.

### Verification

Check if DNSSEC is working:

```bash
dig @10.13.13.1 dnssec.vs.uni-due.de +dnssec
```

Look for `ad` (Authenticated Data) flag in the response.

## Query Logging

### Log Retention

**Settings → Logs → DNS Metrics → Retention Period**

Options are **No Logs**, 7, 30, 90, 180, or 365 days. The default is 7 days.

Raw query logs dominate the footprint and scale with query volume. The same
retention window therefore needs very different disk space on different
deployments. **Settings → Logs** reports the actual size on disk; use that
figure to size a volume. Per-peer query logging can be
switched off for high-volume devices. The data behind the trend chart is small
compared with the raw logs.

### Purge Logs

**Settings → Logs → DNS Metrics → Delete all DNS Metrics → Purge**

Immediately delete all stored DNS query data.

### Storage Location

Raw query logs, used by the log viewer, are stored at:

```text
/app/data/dns/queries/
```

The DNS trend chart shows all and blocked queries and the block rate. Its history
is kept as long as the DNS log retention allows. History from before 2.1.0 is not
carried over.

## DNS Ad-Blocking Mode

### Temporary Disable

Administrators switch ad-blocking with the **DNS ad-blocking** menu on the **DNS**
page. API clients send the mode to `POST /api/dns/adblocker/mode`.

| Menu entry | API mode | Behavior |
|------------|----------|----------|
| Enable | `enable` | Enable immediately, clear any timer |
| Disable | `disable` | Disable indefinitely |
| Disable for 1h | `disable_1h` | Disable for 1 hour, then auto-enable |
| Disable until 00:00 UTC | `disable_today` | Disable until the next 00:00 UTC |

### Timer Behavior

- The timer runs on the server
- It survives a restart of WireBuddy

## Per-Peer Blocklist Selection

### Configuration

Each peer can have custom blocklist selection:

**Peers → Add Peer / Edit Peer → DNS & Filtering**

| Option | Behavior |
|--------|----------|
| **Use DNS ad-blocking (WireBuddy) enabled + all blocklists selected** | Use all globally enabled blocklists |
| **Use DNS ad-blocking (WireBuddy) enabled + subset selected** | Apply only the selected blocklists to this peer |
| **Use DNS ad-blocking (WireBuddy) enabled + no blocklists selected** | Keep WireBuddy DNS, but disable blocklist enforcement for this peer |
| **Use DNS ad-blocking (WireBuddy) disabled** | Client falls back to Cloudflare (`1.1.1.1`) and Quad9 (`9.9.9.9`) |

### Use Cases

- **Children's devices:** Enable all blocklists including Adult
- **Work devices:** Use only Moderate blocklist
- **Gaming devices:** Disable ad-blocking to avoid issues
- **Guest devices:** Use Balanced blocklist

## Integration with WireGuard

### Automatic DNS Configuration

When creating or editing peers:

1. Enable **Use DNS ad-blocking (WireBuddy)** to route DNS through the VPN
2. WireBuddy injects the interface gateway IP into the generated client configuration
3. Optionally select a per-peer blocklist profile in **Active Blocklists**

### DNS Server Binding

The DNS resolver binds to WireGuard interface IPs only:

- Prevents conflicts with host DNS (in Docker host network mode)
- Each interface's gateway IP becomes a DNS listening address
- Example: `10.13.13.1:53` for the `wg0` interface

## Troubleshooting

### Unbound Not Installed

Symptoms:
- All DNS controls are disabled
- Buttons show "Unbound not installed" tooltip
- API returns `503 Service Unavailable`

Solution:
- Use the Docker image which includes Unbound
- Or install Unbound manually: `apt install unbound`

### Config Reload Failed

If DNS settings don't apply:

1. Check Unbound logs:
   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml logs wirebuddy | grep -i unbound
   ```

2. Validate configuration (WireBuddy runs the same check before every reload
   and skips the reload if it fails):
   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml exec wirebuddy \
     unbound-checkconf /etc/unbound/unbound.conf
   ```

3. Restart DNS:
   - Settings → DNS → Restart

### High Memory Usage

Large blocklists increase Unbound's memory use. To reduce memory:

1. Disable aggressive blocklists (HaGeZi Pro)
2. Use fewer blocklists
3. Restart Unbound to clear stale cache

## API Reference

### Key Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/dns/adblocker/status` | GET | Read current DNS ad-blocking state and active disable timer |
| `/api/dns/status` | GET | DNS status and statistics |
| `/api/dns/config` | GET/POST | DNS configuration |
| `/api/dns/test-upstream` | POST | Validate upstream DNS-over-TLS server reachability |
| `/api/dns/blocklist/sources` | GET/POST | Blocklist selection |
| `/api/dns/blocklist/count` | GET | Get current blocklist domain count |
| `/api/dns/blocklist/update` | POST | Trigger a blocklist refresh |
| `/api/dns/custom-rules` | GET/PATCH | Custom rules management |
| `/api/dns/custom-rules/actions` | POST | Apply bulk custom-rule actions |
| `/api/dns/adblocker/mode` | POST | Change DNS ad-blocking mode |
| `/api/dns/logs` | GET | Query log data |
| `/api/dns/logs` | DELETE | Purge stored DNS query logs |
| `/api/dns/storage` | GET | Inspect DNS log and metrics storage usage |
| `/api/dns/selftest` | GET | Run DNS health checks |
| `/api/dns/restart` | POST | Restart the DNS service |
| `/api/dns/start` | POST | Start the DNS service |
| `/api/dns/stop` | POST | Stop the DNS service |

See [API Documentation](../api/endpoints.md#dns) for full details.

## Next Steps

- [DNS Features](../features/dns.md) - User guide
- [Security Configuration](security.md) - Security settings
- [Environment Variables](environment.md) - Server configuration
