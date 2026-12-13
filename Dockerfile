# Base image is pinned by digest (tag kept for readability). Renovate/Dependabot
# or a manual bump should update both together.
FROM python:3.14-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67

# The Bitwarden CLI version and integrity hashes come from bw-cli/package.json
# and bw-cli/package-lock.json (single source of truth for the pin).
# Install scripts are disabled; if a dependency ever needs a postinstall step,
# allow it for that package by name rather than dropping --ignore-scripts.
# The bridge uses the Python standard library, so remove pip's bundled
# dependencies and the ensurepip wheel that can reinstall them.
COPY bw-cli/package.json bw-cli/package-lock.json /opt/bw-cli/

# apk upgrade pulls in Alpine security fixes published after the pinned base
# image was built (busybox 1.37.0-r32, openssl, sqlite-libs) so the Trivy gate
# passes until the base digest is next bumped.
RUN apk upgrade --no-cache \
    && apk add --no-cache nodejs npm \
    && cd /opt/bw-cli \
    && npm ci --ignore-scripts --omit=dev --no-audit --no-fund \
    && ln -s /opt/bw-cli/node_modules/.bin/bw /usr/local/bin/bw \
    && npm cache clean --force \
    && bw --version >/dev/null \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip

# Run as a fixed non-root user. The bw CLI keeps its state (and HOME/npm
# caches) under /data, which the chart mounts as an emptyDir so the root
# filesystem can stay read-only.
RUN addgroup -g 10001 -S bridge \
    && adduser -u 10001 -S -G bridge -h /data -s /sbin/nologin bridge \
    && mkdir -p /data/bw \
    && chown -R 10001:10001 /data

ENV HOME=/data \
    BITWARDENCLI_APPDATA_DIR=/data/bw

WORKDIR /app

USER 10001:10001

CMD ["python", "/app/bridge_server.py"]
