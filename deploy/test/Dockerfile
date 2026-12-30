# Development/test harness for running the root-only integration suite on
# macOS/Windows via Docker Desktop/OrbStack. Production worker image lives in
# deploy/ in later milestones.
FROM golang:1.26-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        e2fsprogs \
        iproute2 \
        nftables \
        tar \
        util-linux \
        zstd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
