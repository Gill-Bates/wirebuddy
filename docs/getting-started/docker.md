---
title: Docker Setup
---

# Docker Setup Guide

WireBuddy's supported container deployment uses Docker host networking on a
Linux host. The repository contains the master Compose file at
`docker/docker-compose.yml` and the node Compose file at
`docker/docker-compose.node.yml`.

## Prerequisites

- Linux host (amd64 or arm64)
- Docker Engine and Docker Compose
- WireGuard support in the host kernel (Linux 5.6+ or a compatible module)
- IP forwarding enabled on the host

Containers share the host kernel. The image therefore supplies `wg` and
`wg-quick`, but it cannot supply the WireGuard kernel implementation.

## Docker Compose

Clone the repository and create the environment file:

```bash
git clone https://github.com/Gill-Bates/wirebuddy.git
cd wirebuddy
cp .env-example .env
```

Generate a key and store it as `WIREBUDDY_SECRET_KEY` in `.env`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

The key must contain at least 32 UTF-8 bytes. Keep it unchanged across
container recreations; changing or losing it makes encrypted WireGuard and 2FA
secrets unreadable.

Start WireBuddy from the repository root:

```bash
docker compose --env-file .env -f docker/docker-compose.yml up -d
```

View the startup output, which contains the bootstrap password:

```bash
docker compose --env-file .env -f docker/docker-compose.yml logs -f wirebuddy
```

WireBuddy prints the generated temporary password once to the console, outside
the normal log handlers, and never stores it. Find it in the output above.


Open `http://<server-ip>:8000` and sign in as `admin` with that temporary
password. The first login requires a password change.

!!! warning "First sign-in is plain HTTP"
    Until HTTPS is enabled, the bootstrap password and session travel in clear
    text. Sign in from the host itself, over an SSH tunnel
    (`ssh -L 8000:127.0.0.1:8000 <server>`) or from a trusted network.

!!! note "Why the full Compose command?"
    The Compose file lives in `docker/`, while `.env` lives in the repository
    root. Passing both paths explicitly makes configuration resolution
    independent of the current working directory.

## Included Compose Security

The supplied Compose service uses:

- `network_mode: host`
- all capabilities dropped, then re-added individually: `NET_ADMIN` for
  WireGuard, plus `NET_BIND_SERVICE`, `SETUID`, `SETGID`, `CHOWN`,
  `DAC_OVERRIDE`, and `KILL` for the bundled Unbound resolver
- `no-new-privileges:true`
- `init: true` and a limit of 512 processes (`pids_limit`)
- a 40-second stop grace period
- with `init: true`, `docker stop` reports exit code 143 instead of 0; this has
  no effect with `restart: always`, but matters for `restart: on-failure` or
  exit-code monitoring
- bounded JSON-file log rotation
- the image's readiness health check against `/ready` (the Compose file
  defines no health check of its own)

Do not switch the service to bridge or macvlan networking. WireBuddy verifies
host networking at startup because interface management and conntrack
statistics require the host network namespace.

`WIREBUDDY_SKIP_NETWORK_CHECK=1` is a development/CI escape hatch, not a
production setting.

## Persistent Data

The Compose file mounts `docker/data/` at `/app/data` in the container.

| Path | Content |
|---|---|
| `wirebuddy.db` | Users, interfaces, peers, settings, and node state |
| `certs/` | ACME certificates and account material |
| `dns/` | Generated Unbound configuration and DNS query data |
| `metrics/` | Traffic, DNS trend, network, and speed-test metrics |
| `geolite2/` | Downloaded GeoLite2 City and ASN databases |

Back up both `docker/data/` and the secret key. The application also provides
backup and restore controls under **Settings → Backup**.

## Custom Web Port or Bind Address

The GUI port and localhost-only setting are normally managed under
**Settings → General → Server Settings** and take effect after restart.

Docker deployments can override them in `.env`. A value set there takes
precedence over the Settings; without it, the port from the Settings applies:

```bash
WIREBUDDY_HOST=0.0.0.0
WIREBUDDY_PORT=8080
```

Because host networking is used, no Docker `ports:` mapping is required. The
selected port must be free on the host.

Without `WIREBUDDY_HOST`, the default bind address is unchanged: the
**Only listen on Localhost** setting decides, otherwise `0.0.0.0`.

## Reverse Proxy

The Docker entrypoint trusts forwarded headers from loopback by default. For a
same-host Caddy or nginx proxy, this needs no configuration. If the proxy
connects from another address, set `WIREBUDDY_TRUSTED_PROXIES` to the exact
proxy IP or CIDR — this single variable covers both Uvicorn's forwarded-header
trust and the application-level client-IP/HTTPS-cookie detection. A wildcard
(`*`) is rejected.

```bash
WIREBUDDY_TRUSTED_PROXIES=192.168.1.10/32
WIREBUDDY_PUBLIC_ORIGIN=https://vpn.example.com
```

With a proxy on the same host (for example Caddy), WireBuddy does not need to
be reachable from the network. Bind it to loopback and set the public origin in
`.env`; the Compose file passes both variables through:

```bash
WIREBUDDY_HOST=127.0.0.1
WIREBUDDY_PUBLIC_ORIGIN=https://vpn.example.com
```

Leave `WIREBUDDY_HOST` unset when clients connect to WireBuddy directly.

See [Environment Variables](../configuration/environment.md) and the
[Installation Guide](installation.md#reverse-proxy) for complete proxy
examples.

## Docker Run

Compose is recommended. An equivalent basic container can be started with:

```bash
docker run -d \
  --name wirebuddy \
  --network host \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --cap-add NET_BIND_SERVICE \
  --cap-add SETUID \
  --cap-add SETGID \
  --cap-add CHOWN \
  --cap-add DAC_OVERRIDE \
  --cap-add KILL \
  --security-opt no-new-privileges:true \
  --stop-timeout 40 \
  --init \
  --pids-limit 512 \
  -e WIREBUDDY_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  -e WIREBUDDY_DATA_DIR=/app/data \
  -v wirebuddy-data:/app/data \
  --restart always \
  giiibates/wirebuddy:latest
```

Persist the generated secret separately before relying on this example for a
production installation.

## Health Checks

Two unauthenticated probes are available:

- `/health`: liveness check; `status` is `degraded` when a metric store could not
  be opened at startup. A corrupt store is renamed into `data/metrics-quarantine`
  and recreated empty; see
  [Corrupt Metric Files](../features/monitoring.md#corrupt-metric-files).
- `/ready`: readiness including database, scheduler, and expected DNS
  ingestion state

The image health check, which the supplied Compose file inherits, uses `/ready`, so the
container is reported unhealthy when the database, the scheduler or the DNS log
ingestion stops working. Use `/health` where you only need to know that the
process answers.

## Updating

Read the [changelog](../changelog.md) first. A new release can change the Compose
file, so update the repository too.

```bash
git pull
docker compose --env-file .env -f docker/docker-compose.yml pull
docker compose --env-file .env -f docker/docker-compose.yml up -d
```

Use `latest` for the current stable release or pin an existing full release
tag (`X.Y.Z`) from [Docker Hub](https://hub.docker.com/r/giiibates/wirebuddy/tags).

A rebuild of an already released version (for example for OS security updates)
keeps the application version and is published under an immutable tag
`X.Y.Z-build.N`. The `X.Y.Z` tag and, for the newest stable version, `latest`
move to the newest build. Pin a `-build.N` tag to run exactly one build.

## Managing the Container

```bash
# Status
docker compose --env-file .env -f docker/docker-compose.yml ps

# Restart
docker compose --env-file .env -f docker/docker-compose.yml restart wirebuddy

# Shell
docker compose --env-file .env -f docker/docker-compose.yml exec wirebuddy bash

# WireGuard status
docker compose --env-file .env -f docker/docker-compose.yml exec wirebuddy wg show
```

## Remote Node

Remote nodes use `docker/docker-compose.node.yml` and an enrollment token plus
verification key created by the master. Follow the
[Multi-Node Deployment](../features/multi-node.md) guide rather than adapting
the master Compose service.

## Troubleshooting

If the container exits during startup:

```bash
docker compose --env-file .env -f docker/docker-compose.yml logs wirebuddy
docker compose --env-file .env -f docker/docker-compose.yml config
docker inspect wirebuddy --format '{{.HostConfig.NetworkMode}}'
```

The final command must print `host`. Also verify that the host kernel provides
WireGuard (`modprobe wireguard`), the configured GUI port is free, and the secret key has at least 32 bytes.

## Next Steps

- [First Steps](first-steps.md)
- [Environment Variables](../configuration/environment.md)
- [Security Best Practices](../security/best-practices.md)
