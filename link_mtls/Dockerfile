ARG BUILD_FROM=ghcr.io/home-assistant/base:3.24-2026.11.1@sha256:5021aac8a4b7f2a1397e23a9749dfe9f736463ffa471df6b200216c68d530fe6
FROM $BUILD_FROM

ARG BUILD_VERSION=0.2.11
ARG BUILD_ARCH

ENV LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Alpine's own packages: no compiler, no pip, versions that match the tests.
RUN apk add --no-cache \
        python3 \
        py3-aiohttp \
        py3-cryptography \
        py3-qrcode \
        tzdata

COPY app /app

WORKDIR /app
# The base image starts this under s6-overlay, which clears the environment. with-contenv restores it,
# including SUPERVISOR_TOKEN (without it every Supervisor and Core call is refused).
CMD [ "/command/with-contenv", "python3", "-m", "link_mtls" ]

LABEL \
    io.hass.version="${BUILD_VERSION}" \
    io.hass.type="app" \
    io.hass.arch="aarch64|amd64" \
    org.opencontainers.image.title="Home Assistant Link mTLS Certificates" \
    org.opencontainers.image.description="Client certificates for Home Assistant Link remote access" \
    org.opencontainers.image.source="https://github.com/brandon-claps/ha-link-mtls" \
    org.opencontainers.image.licenses="MIT"
