# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /app

# Cache Cargo dependencies before copying full source
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs \
    && cargo build --release \
    && rm -rf src

# Build release binary (with embedded web/dist, rules, and NanoScore model)
COPY src ./src
COPY assets ./assets
COPY rules ./rules
COPY models ./models
COPY web/dist ./web/dist
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /data
COPY --from=builder /app/target/release/nanowaf /usr/local/bin/nanowaf
COPY nanowaf.example.toml /etc/nanowaf/nanowaf.example.toml
COPY rules /etc/nanowaf/rules
COPY models /etc/nanowaf/models
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 8080 9090
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
