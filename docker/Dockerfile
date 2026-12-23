# syntax=docker/dockerfile:1
# Builder and runtime share one Python base digest (docker/Dockerfile.wheels; tests/test_private_wheels.py).
ARG PYTHON_IMAGE=python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f

# Empty on purpose: `--build-context wheels=<dir>` supplies the tested wheels (docker/Dockerfile.wheels),
# and a build without it fails in builder.
FROM scratch AS wheels
# uv only exports the locked requirements here (pip installs them); it never reaches the runtime stage.
FROM ${UV_IMAGE} AS uv
FROM ${PYTHON_IMAGE} AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

WORKDIR /build

ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PIP_DISABLE_PIP_VERSION_CHECK=1
COPY --from=uv /uv /usr/local/bin/uv
# The public dependencies come hashed from uv.lock, wheels only. The gillbates-* packages are the
# checked wheels of the wheels context, matched to uv.lock by tools/private_wheels.py (the CI job
# verified SHA256SUMS before passing the context), so no git, compiler or token is needed here.
COPY pyproject.toml uv.lock ./
RUN --mount=type=bind,from=wheels,target=/tmp/libs-wheels \
    --mount=type=bind,source=tools/private_wheels.py,target=/tmp/private_wheels.py \
    set -eu; \
    uv export --frozen --no-dev --no-emit-project --no-annotate --no-header \
        | { grep -v '^gillbates-' || true; } > /tmp/requirements.txt; \
    test -s /tmp/requirements.txt; \
    python /tmp/private_wheels.py --lock uv.lock wheels /tmp/libs-wheels > /tmp/wheel-paths; \
    mapfile -t private < /tmp/wheel-paths; \
    pip install --no-cache-dir --root-user-action=ignore --prefix /opt/venv --require-hashes --only-binary :all: --no-deps -r /tmp/requirements.txt; \
    pip install --no-cache-dir --root-user-action=ignore --prefix /opt/venv --no-deps "${private[@]}"; \
    PYTHONPATH=/opt/venv/lib/python3.14/site-packages pip check; \
    PYTHONPATH=/opt/venv/lib/python3.14/site-packages python -c "import gillbates_auth_toolkit.passkeys, gillbates_country_flags, gillbates_geoip, gillbates_github_release_checker, gillbates_logging, gillbates_public_ip, gillbates_shutdown_handler, gillbates_smtp_client, gillbates_speedtest, gillbates_sqlite_toolkit, gillbates_tsdb_sqlite"; \
    find /opt/venv -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +

# Build the current upstream wireguard-tools tree. BuildKit resolves the mutable
# Git ref on every build, so a new upstream commit invalidates this layer
# instead of silently reusing an old distribution package.
FROM ${PYTHON_IMAGE} AS wireguard-tools-builder

WORKDIR /build

# Defaults to the branch, which is the right thing for a local build: "give me
# current upstream". A release must not leave it at that, because the amd64 and
# arm64 jobs are separate runners that reach this layer minutes apart and would
# each resolve "master" on its own - an upstream commit landing in that window
# would put two different wg builds in the two halves of one manifest. The
# release workflow resolves the branch to a commit SHA once and passes it here.
ARG WIREGUARD_TOOLS_REF=master

ADD --keep-git-dir=true https://git.zx2c4.com/wireguard-tools.git#${WIREGUARD_TOOLS_REF} /build/wireguard-tools

# git is required so the Makefile's `git describe --dirty` call can embed a
# real WIREGUARD_TOOLS_VERSION; without it the lookup fails silently and the
# binary ships with no version string despite --keep-git-dir=true above.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        git; \
    mkdir -p /out; \
    make -C /build/wireguard-tools/src -j"$(nproc)"; \
    make -C /build/wireguard-tools/src \
        DESTDIR=/out \
        PREFIX=/usr \
        WITH_BASHCOMPLETION=no \
        WITH_SYSTEMDUNITS=no \
        WITH_WGQUICK=yes \
        install; \
    strip /out/usr/bin/wg; \
    /out/usr/bin/wg --version; \
    test -x /out/usr/bin/wg-quick

# Fetch the upstream librespeed-cli Go client (librespeed/speedtest-cli), which
# replaces the Debian package. The binary is verified against the release's
# checksums.txt before it is extracted; nothing unverified reaches the image.
FROM ${PYTHON_IMAGE} AS librespeed-cli-fetcher
# "latest" is the right default for a local build: it resolves to the newest
# stable release (GitHub's /releases/latest skips drafts and prereleases) when
# this layer is built, and a cached layer keeps that version until the cache is
# dropped (--no-cache-filter librespeed-cli-fetcher). A release must not leave
# it at "latest": the amd64 and arm64 jobs run minutes apart, so the meta job of
# docker-build.yml resolves the version once and passes it as e.g. "1.0.15".
ARG LIBRESPEED_CLI_VERSION=latest
# Resolved once per release in the meta job, like in runtime-base; it also keys
# this layer on a new date so a "latest" build does not reuse a stale download.
ARG APT_CACHE_DATE
ARG TARGETARCH
RUN set -eux; \
    echo "cache date: ${APT_CACHE_DATE:-unset}"; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    base=https://github.com/librespeed/speedtest-cli/releases; \
    version="${LIBRESPEED_CLI_VERSION#v}"; \
    if [ "$version" = latest ]; then \
        tag="$(curl -fsSI --proto '=https' --tlsv1.2 --retry 5 --retry-all-errors -o /dev/null -w '%{redirect_url}' "$base/latest")"; \
        tag="${tag##*/}"; \
        version="${tag#v}"; \
    fi; \
    printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; esac; \
    asset="librespeed-cli_${version}_linux_${TARGETARCH}.tar.gz"; \
    mkdir -p /tmp/dl /out/usr/local/bin; \
    cd /tmp/dl; \
    curl -fsSL --proto '=https' --tlsv1.2 --retry 5 --retry-all-errors -O "$base/download/v${version}/${asset}"; \
    curl -fsSL --proto '=https' --tlsv1.2 --retry 5 --retry-all-errors -O "$base/download/v${version}/checksums.txt"; \
    # Exact file-name match, so a longer asset name that contains this one never matches.
    awk -v name="$asset" 'NF == 2 && ($2 == name || $2 == "*" name) && length($1) == 64 && $1 ~ /^[0-9a-f]+$/' checksums.txt > asset.sha256; \
    test "$(wc -l < asset.sha256)" -eq 1; \
    sha256sum -c asset.sha256; \
    tar -xzf "$asset" -C /out/usr/local/bin librespeed-cli; \
    chmod 0755 /out/usr/local/bin/librespeed-cli; \
    chown 0:0 /out/usr/local/bin/librespeed-cli; \
    if [ "$TARGETARCH" = amd64 ]; then /out/usr/local/bin/librespeed-cli --version; fi
# ─────────────────────────────────────────────────────────────
# The base is the digest pinned in ARG PYTHON_IMAGE, shared with docker/Dockerfile.wheels.
FROM ${PYTHON_IMAGE} AS runtime-base

ARG APP_VERSION
ARG BUILD_DATE
ARG VCS_REF
# Maintenance builds keep APP_VERSION and are told apart by these three; empty for a tag release.
ARG BUILD_ID
ARG BUILD_INTENT
ARG BUILD_INPUTS

# Cache buster for the apt layer below. Without it, a release whose apt layer is
# restored from the build cache silently skips `apt-get upgrade` and ships the
# security patches of whenever that layer was first built - which defeats the
# point of running the upgrade at all. Resolved once per release in the meta job
# of docker-build.yml so both architectures key this layer on the same value; a
# date rather than a timestamp, so re-running one release still reuses the layer.
ARG APT_CACHE_DATE

LABEL maintainer="Gill-Bates <github.com/Gill-Bates>" \
    description="WireBuddy - Self-hosted WireGuard management with DNS ad-blocking, multi-node clusters and traffic analytics" \
    org.opencontainers.image.version="${APP_VERSION}" \
    org.opencontainers.image.created="${BUILD_DATE}" \
    org.opencontainers.image.revision="${VCS_REF}" \
    io.github.gill-bates.wirebuddy.build-id="${BUILD_ID}" \
    io.github.gill-bates.wirebuddy.build-intent="${BUILD_INTENT}" \
    io.github.gill-bates.wirebuddy.build-inputs="${BUILD_INPUTS}" \
    org.opencontainers.image.licenses="MPL-2.0" \
    org.opencontainers.image.source="https://github.com/Gill-Bates/wirebuddy"

WORKDIR /app

# Never install Debian's WireGuard packages. The userspace tools are copied
# from the official upstream build stage below; the host supplies WireGuard.
COPY docker/apt-no-distro-wireguard.pref /etc/apt/preferences.d/no-distro-wireguard.pref

# Install runtime dependencies and assert that the APT pin is effective.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    for package in wireguard wireguard-tools wireguard-dkms; do \
        candidate="$(apt-cache policy "$package" | awk '/Candidate:/ { print $2 }')"; \
        test "$candidate" = "(none)"; \
    done; \
    # Pull latest security patches (e.g. openssl). The base image is pinned to a
    # digest (see ARG PYTHON_IMAGE), so this is the only step
    # that moves the OS packages forward - and APT_CACHE_DATE above is what stops
    # a cached layer from skipping it.
    echo "apt cache date: ${APT_CACHE_DATE:-unset}"; \
    apt-get install -y --no-install-recommends \
        bash \
        iptables \
        iproute2 \
        conntrack \
        unbound \
        dns-root-data \
        openresolv \
        procps \
        curl \
        ca-certificates \
        sqlite3 \
        tzdata; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

# librespeed-cli lands in /usr/local/bin, one of the two paths gillbates_speedtest trusts.
COPY --from=librespeed-cli-fetcher /out/ /
# gillbates_speedtest tries /usr/bin first, so a Debian librespeed-cli would shadow the upstream binary.
# "deinstall ... config-files" is not installed; only an installed package or a /usr/bin binary fails.
RUN set -eu; \
    if dpkg-query -W -f='${Status}' librespeed-cli 2>/dev/null | grep -qx 'install ok installed'; then \
        echo "Debian librespeed-cli must not be installed" >&2; exit 1; \
    fi; \
    test ! -e /usr/bin/librespeed-cli; \
    /usr/local/bin/librespeed-cli --version >/dev/null
# Install wg and wg-quick from the current official upstream source tree.
COPY --from=wireguard-tools-builder /out/ /
RUN wg --version && \
    command -v wg-quick >/dev/null

# Keep the dependency/toolchain layer independently buildable for validation.
FROM runtime-base AS runtime

ARG VCS_REF

# The builder's locked site-packages go straight into the system interpreter,
# which comes from the same python base image.
COPY --from=builder /opt/venv/lib/python3.14/site-packages/ /usr/local/lib/python3.14/site-packages/
COPY pyproject.toml .
RUN python -c "import gillbates_auth_toolkit.passkeys, gillbates_country_flags, gillbates_geoip, gillbates_github_release_checker, gillbates_logging, gillbates_public_ip, gillbates_shutdown_handler, gillbates_smtp_client, gillbates_speedtest, gillbates_sqlite_toolkit, gillbates_tsdb_sqlite" && \
    # pip is a build-time tool, not needed to run the app; removing it also
    # drops its vendored setuptools/msgpack copies from the shipped image.
    pip uninstall -y pip && \
    find /usr/local/lib/python3.14/site-packages -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +

# Copy only application code (relies on .dockerignore)
COPY app ./app
# pyproject.toml is already in place from the dependency layer above; it also
# carries the release version app/utils/version.py reads at runtime.
# Generated from VCS_REF instead of COPY-ing a BUILD_INFO file so local
# `docker build` works without a CI-only pre-step. Falls back to "dev" when
# no VCS_REF is passed (see app/utils/version.py).
RUN printf '%s' "${VCS_REF:-dev}" > BUILD_INFO
COPY LICENSE .
COPY CHANGELOG.md .

# Note: GeoIP databases (GeoLite2-City.mmdb, GeoLite2-ASN.mmdb) are
# automatically downloaded on first startup and updated weekly at runtime.
# No need to bake them into the image; /app/data/geolite2 is created below.

# Note: Vendor fonts (Material Icons, Roboto Flex, Noto Serif) are committed
# under app/static/vendor/fonts/ and copied in with the app code above.

# Note: Country flags are the SVGs bundled in the gillbates-country-flags
# package (installed with the dependencies) and are served locally.

# Create data and log directories + DNSSEC root key
# Note: Container runs as root for WireGuard/iptables commands
# Security is enforced via capabilities + no-new-privileges in compose
RUN set -eux; \
    mkdir -p /app/data /app/data/geolite2 /var/log/unbound /etc/wireguard /var/lib/unbound; \
    chown -R unbound:unbound /var/log/unbound /var/lib/unbound; \
    install -o unbound -g unbound -m 0644 \
        /usr/share/dns/root.key \
        /var/lib/unbound/root.key; \
    test -s /var/lib/unbound/root.key

# Persistent data volume
VOLUME ["/app/data"]

# Expose web UI, WireGuard, and DNS ports
EXPOSE 8000/tcp
EXPOSE 51820/udp
EXPOSE 53/udp
EXPOSE 53/tcp

# Health check using curl (faster than Python). healthcheck.sh probes /ready
# on the scheme, address and port this start actually serves, as recorded by
# app.server, so it follows gui_port, WIREBUDDY_PORT and built-in HTTPS alike.
COPY --chmod=0755 docker/healthcheck.sh /usr/local/bin/wirebuddy-healthcheck
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=5 \
    CMD ["/usr/local/bin/wirebuddy-healthcheck"]

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

ENV UVICORN_GRACEFUL_SHUTDOWN_TIMEOUT=8

# X-Forwarded-For / X-Real-IP proxy header handling.
#
# Single variable for both uvicorn's --forwarded-allow-ips (set in
# entrypoint.sh) and the application-level proxy-trust checks in
# app/utils/config.py, app/api/frontend_status.py and app/api/nodes_sync.py.
# Defaults to loopback only, so a reverse proxy on the same host (Caddy,
# nginx) is trusted out of the box while non-loopback sources are not. For a
# proxy on a different host or in a separate container network, set this to
# that proxy's IP(s)/CIDR(s):
#   WIREBUDDY_TRUSTED_PROXIES=172.18.0.2,172.18.0.3
ENV WIREBUDDY_TRUSTED_PROXIES="127.0.0.1,::1"

COPY --chmod=0755 docker/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
