# syntax=docker/dockerfile:1

# The base image for every stage, in one place so a release can pin it to a
# digest. Left as a plain tag by default, which is what a local `docker build`
# wants; .github/workflows/docker-build.yml resolves
# python:3.14-slim@sha256:... once in its meta job and passes it to both
# architecture builds, so amd64 and arm64 cannot end up on two different
# pushes of the same tag.
ARG PYTHON_BASE=python:3.14-slim

# The private gillbates-* packages are built as stripped wheels and checked in
# the same RUN, so no unchecked layer is cached. The token is a BuildKit secret
# (`--secret id=python_libraries_token,env=RELEASE_TOKEN`), never ARG/ENV, and
# reaches git through a credential helper scoped to that repository.
FROM ${PYTHON_BASE} AS libs

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /build

COPY pyproject.toml ./
COPY docker/check_private_packages.py /opt/check_private_packages.py
RUN --mount=type=secret,id=python_libraries_token,required=true \
    set -euo pipefail; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends build-essential ca-certificates git; \
    rm -rf /var/lib/apt/lists/*; \
    export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 \
        GIT_CONFIG_KEY_0=credential.https://github.com/Gill-Bates/python-libraries.git.helper \
        GIT_CONFIG_VALUE_0='!f() { echo username=x-access-token; echo "password=$(cat /run/secrets/python_libraries_token)"; }; f' \
        GIT_CONFIG_KEY_1=credential.useHttpPath GIT_CONFIG_VALUE_1=true; \
    python -c 'import tomllib; print("\n".join(r for r in tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"] if r.lower().startswith("gillbates-")))' \
        > /tmp/private-requirements.txt; \
    expected="$(wc -l < /tmp/private-requirements.txt)"; \
    (( expected > 0 )) || { echo "pyproject.toml lists no gillbates-* requirement" >&2; exit 1; }; \
    tr '\n' '\0' < /tmp/private-requirements.txt \
        | xargs -0 -n1 -P"$expected" pip wheel --no-cache-dir --no-deps --wheel-dir /wheels; \
    built="$(find /wheels -name 'gillbates_*.whl' | wc -l)"; \
    (( built == expected )) || { echo "built ${built} gillbates wheels, expected ${expected}" >&2; exit 1; }; \
    python /opt/check_private_packages.py --require-stripped wheels /wheels; \
    rm -f /tmp/private-requirements.txt

FROM ${PYTHON_BASE} AS builder

WORKDIR /build

# uv only exists in this stage. UV_VERSION pins the tool that reads uv.lock; the
# lock itself pins every package, so the image resolves what CI tested.
ARG UV_VERSION=0.12.1
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# The locked runtime dependencies come from uv.lock without the gillbates-*
# entries; those are installed only from the checked wheels of the libs stage,
# so no git, compiler or token is needed here.
COPY pyproject.toml uv.lock ./
RUN --mount=type=bind,from=libs,source=/wheels,target=/tmp/libs-wheels \
    set -eu; \
    pip install --no-cache-dir "uv==${UV_VERSION}"; \
    uv export --locked --no-dev --no-emit-project --no-emit-package gillbates-country-flags \
        --no-emit-package gillbates-geoip --no-emit-package gillbates-logging \
        --no-emit-package gillbates-public-ip --no-emit-package gillbates-shutdown-handler \
        --no-emit-package gillbates-speedtest -o /tmp/requirements.txt; \
    uv venv /opt/venv; \
    uv pip install --python /opt/venv/bin/python --no-cache --require-hashes --no-deps -r /tmp/requirements.txt; \
    pip install --no-cache-dir --no-deps --root-user-action=ignore --prefix /opt/venv /tmp/libs-wheels/gillbates_*.whl; \
    /opt/venv/bin/python -c "import gillbates_country_flags, gillbates_geoip, gillbates_logging, gillbates_public_ip, gillbates_shutdown_handler, gillbates_speedtest"; \
    find /opt/venv -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +

# Build the current upstream wireguard-tools tree. BuildKit resolves the mutable
# Git ref on every build, so a new upstream commit invalidates this layer
# instead of silently reusing an old distribution package.
FROM ${PYTHON_BASE} AS wireguard-tools-builder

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
FROM ${PYTHON_BASE} AS librespeed-cli-fetcher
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
# PYTHON_BASE is only pinned to a digest when docker-build.yml's meta job
# resolves it and passes it as a build arg (see the ARG PYTHON_BASE comment
# above). A plain `docker build` without that arg uses the mutable
# python:3.14-slim tag, which is intentional for local iteration but is not
# reproducible; only CI-built release images carry the digest pin.
FROM ${PYTHON_BASE} AS runtime-base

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
    # digest for a release build (see ARG PYTHON_BASE), so this is the only step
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
RUN python -c "import gillbates_country_flags, gillbates_geoip, gillbates_logging, gillbates_public_ip, gillbates_shutdown_handler, gillbates_speedtest" && \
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

# Run with proxy headers for reverse proxy support (Caddy/Nginx)
COPY --chmod=0755 docker/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
