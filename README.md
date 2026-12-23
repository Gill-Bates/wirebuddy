<p align="center">
  <img src=".github/img/wirebuddy_black.svg#gh-light-mode-only" width="400">
  <img src=".github/img/wirebuddy_white.svg#gh-dark-mode-only" width="400">
</p>

<h2 align="center">Use WireGuard with ease!</h2>

<p align="center">
  <a href="https://github.com/Gill-Bates/wirebuddy/releases"><img src="https://img.shields.io/github/v/release/Gill-Bates/wirebuddy?logo=github&logoColor=white" alt="GitHub Release"></a>
  <a href="https://hub.docker.com/r/giiibates/wirebuddy"><img src="https://img.shields.io/docker/pulls/giiibates/wirebuddy?logo=docker&logoColor=white" alt="Docker Pulls"></a>
  <a href="https://hub.docker.com/r/giiibates/wirebuddy"><img src="https://img.shields.io/badge/Platform-linux%2Famd64%20%7C%20linux%2Farm64-lightgrey?logo=linux&logoColor=white" alt="Supported Platforms"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL%202.0-green.svg" alt="License"></a>
</p>
<p align="center">
  <a href="https://gill-bates.github.io/wirebuddy/getting-started/quick-start/"><img src="https://img.shields.io/badge/Quick%20Start-168B75?style=for-the-badge&logo=docker&logoColor=white" alt="Quick Start"></a>
  <a href="https://gill-bates.github.io/wirebuddy/"><img src="https://img.shields.io/badge/Documentation-34495E?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Documentation"></a>
  <a href="https://gill-bates.github.io/wirebuddy/changelog/"><img src="https://img.shields.io/badge/Changelog-34495E?style=for-the-badge&logo=keepachangelog&logoColor=white" alt="Changelog"></a>
</p>

> **Why another GUI?** It's simple: I didn't like any of the GUIs that existed so far. They were either missing features, too basic, or no longer maintained.
>
> WireBuddy sets out to get everything right from the start: a modern platform, plenty of features, accurate metric tracking, and features you won't find anywhere else. Try WireBuddy and see for yourself!

## Screenshots

<p align="center">
  <img src=".github/img/screen_2.jpeg" alt="WireBuddy dashboard: nodes, connections, traffic, bandwidth, peer locations map, and speedtest history" width="800"><br>
  <em>Dashboard — network status, peer locations, and speedtest history at a glance.</em>
</p>

<details>
  <summary align="center"><b>More screenshots</b></summary>
  <br>
  <p align="center">
    <img src=".github/img/screen_1.jpeg" alt="WireBuddy login screen" width="800"><br>
    <em>Login — Auto/Light/Dark theme toggle, no account enumeration on failed attempts.</em>
  </p>
  <p align="center">
    <img src=".github/img/screen_3.jpeg" alt="WireBuddy traffic page: per-peer chart plus destination breakdown by country and ASN" width="800"><br>
    <em>Traffic — per-peer RX/TX charts with destination breakdown by country and ASN.</em>
  </p>
  <p align="center">
    <img src=".github/img/screen_4.jpeg" alt="WireBuddy DNS ad-blocking: query stats, top blocked domains, block-rate trend, and live query log" width="800"><br>
    <em>DNS ad-blocking — live query log, top blocked domains, and block-rate trend.</em>
  </p>
  <p align="center">
    <img src=".github/img/screen_5.jpeg" alt="WireBuddy WireGuard settings: global MTU/keepalive/PSK options, interfaces, and traffic analysis toggle" width="800"><br>
    <em>WireGuard Settings — global tunnel defaults, interface management, and traffic analysis.</em>
  </p>
  <p align="center">
    <img src=".github/img/screen_6.jpeg" alt="WireBuddy logs settings: retention sliders and storage stats for traffic, DNS, peer, and speedtest metrics" width="800"><br>
    <em>Logs — per-dataset retention and storage stats, with one-click purge.</em>
  </p>
</details>

---

## ✨ Features

| Category | Highlights |
|---|---|
|  **WireGuard VPN** | Multi-interface management, automatic keypair generation, routing presets, client isolation, QR codes for mobile setup |
|  **Multi-Node** | Distributed VPN clusters, automatic peer sync, metrics aggregation, token-based enrollment, real-time sync via SSE |
|  **DNS Ad-Blocking** | Integrated Unbound resolver with blocklists, DNS-over-TLS, real-time query log, DNSSEC, and per-peer filtering |
|  **Monitoring** | Built-in time-series database, per-peer traffic charts, traffic analysis by country & ASN |
|  **GeoIP** | MaxMind GeoLite2 integration, interactive heatmap, country flags & ASN badges |
|  **HTTPS & Certificates** | Built-in HTTPS with self-signed or Let's Encrypt certificates, HTTP-01 validation, and certificate management |
|  **User Management** | Multi-user roles, Passkeys (WebAuthn) & two-factor authentication (2FA, TOTP), login tracking, container-shell administrator recovery |
|  **Web UI** | Customizable drag-and-drop dashboard, responsive Bootstrap 5, dark/light/auto theme, Material Icons |

---

## 🚀 Getting Started

```bash
docker pull giiibates/wirebuddy:latest
```

For production Docker deployments, WireBuddy expects Linux with `network_mode: host`.

The default setup serves the GUI over HTTP. To use WireBuddy's built-in HTTPS,
enable **Settings → General → Serve GUI over HTTPS**, then restart the
container. It uses a self-signed certificate until you obtain a Let's Encrypt
certificate in **Settings → Let's Encrypt**, and falls back to it whenever that
certificate is expired, not yet valid, or does not cover the host name.

For installation, configuration, and security setup, see the **[Documentation](https://gill-bates.github.io/wirebuddy/)**.

Upgrading to 2.1.0 resets pre-2.1.0 metrics history and requires new 2FA recovery codes; existing passkeys remain valid. Read the [upgrade notes](CHANGELOG.md) before updating.

---

## License

WireBuddy is released under the [Mozilla Public License 2.0](LICENSE). The Docker image also contains
proprietary `gillbates-*` libraries as compiled modules: personal, non-commercial use as part of the
image is allowed, any commercial use needs prior written permission from the copyright holder.

<p align="center">
  <a href="https://www.buymeacoffee.com/tnsteinerx">
    <img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20beer&emoji=%F0%9F%8D%BA&slug=tnsteinerx&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy Me A Coffee">
  </a>
</p>
