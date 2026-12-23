<img src="https://github.com/Gill-Bates/wirebuddy/raw/main/app/static/img/wirebuddy_1c.svg" width="400" alt="WireBuddy logo">

# WireBuddy

Self-hosted WireGuard management with a web UI, ad-blocking DNS resolver, and traffic analytics.

[![Docker Pulls](https://img.shields.io/docker/pulls/giiibates/wirebuddy?logo=docker&logoColor=white)](https://hub.docker.com/r/giiibates/wirebuddy)
[![Platforms](https://img.shields.io/badge/Platform-linux%2Famd64%20%7C%20linux%2Farm64-lightgrey?logo=linux&logoColor=white)](https://hub.docker.com/r/giiibates/wirebuddy/tags)

[Full documentation](https://gill-bates.github.io/wirebuddy/)

## Features

| Area | Detail |
| --- | --- |
| WireGuard | Multiple interfaces, automatic keys, client isolation, QR codes, multi-node clusters |
| DNS | Unbound resolver with blocklists, DNS-over-TLS, DNSSEC, live query log |
| Monitoring | Traffic per peer, country, and ASN with built-in history |
| Access | User roles, passkeys, 2FA, HTTPS with self-signed or Let's Encrypt certificates |

![WireBuddy dashboard: nodes, connections, traffic, bandwidth, peer locations map, and speedtest history](https://raw.githubusercontent.com/Gill-Bates/wirebuddy/main/.github/img/screen_2.jpeg)

## Quick Start

```bash
docker pull giiibates/wirebuddy:latest
```

1. Use a Linux host with WireGuard support in the kernel.
2. Start the container with the Compose file or `docker run` command from the
   [Docker guide](https://gill-bates.github.io/wirebuddy/getting-started/docker/). It needs `network_mode: host` and `WIREBUDDY_SECRET_KEY`.
3. Open `http://<your-server-ip>:8000` and log in as `admin`. The temporary password is printed once
   to the container log (`docker logs wirebuddy`).

> **Upgrading to 2.1.0** resets the metrics history and requires new 2FA recovery codes; passkeys
> remain valid. Read the [upgrade notes](https://gill-bates.github.io/wirebuddy/changelog/) first.

## Documentation

- [Quick start](https://gill-bates.github.io/wirebuddy/getting-started/quick-start/)
- [Environment variables](https://gill-bates.github.io/wirebuddy/configuration/environment/)
- [Multi-node](https://gill-bates.github.io/wirebuddy/features/multi-node/)
- [Changelog](https://gill-bates.github.io/wirebuddy/changelog/)

## License

WireBuddy is released under the [Mozilla Public License 2.0](https://github.com/Gill-Bates/wirebuddy/blob/main/LICENSE). The Docker image also contains
proprietary `gillbates-*` libraries as compiled modules: personal, non-commercial use as part of the
image is allowed, any commercial use needs prior written permission from the copyright holder.

[![Buy me a beer](https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20beer&emoji=%F0%9F%8D%BA&slug=tnsteinerx&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff)](https://www.buymeacoffee.com/tnsteinerx)
