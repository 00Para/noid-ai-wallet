# syntax=docker/dockerfile:1
# Multi-stage container build for NOID AI Wallet stdio MCP server (Glama / container discovery).
# Security invariants:
# - Compiles `noid-vault-cli` with `--locked` and path-remapped debug/source prefixes.
# - Runtime runs as unprivileged `node` user (UID 1000) with minimal OS packages (`ca-certificates`, `curl`).
# - Keys/vaults are NEVER baked into the image; mount a host 0700 data dir at runtime if needed.

FROM rust:1-bookworm@sha256:348bbd81d9ca743b08e1093f830fb4c0460cedbf34e99689bb8f68872a33efd8 AS cli-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
RUN RUSTFLAGS="--remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/src=/src" \
    cargo build --release --locked --bin noid-vault-cli

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/mcp
COPY --chown=node:node mcp/package.json mcp/server.json mcp/server.js mcp/setup.js mcp/LICENSE mcp/README.md ./
COPY --chown=node:node mcp/lib ./lib
COPY --from=cli-builder --chown=node:node /src/target/release/noid-vault-cli /app/mcp/bin/noid-vault-cli
RUN chmod 0755 /app/mcp/bin/noid-vault-cli /app/mcp/server.js /app/mcp/setup.js

USER node
ENTRYPOINT ["node", "/app/mcp/server.js"]
