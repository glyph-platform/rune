# Multi-stage Dockerfile for Rune Mesh VPN
FROM rust:1-bookworm AS builder
WORKDIR /usr/src/rune

# Copy workspace sources and build release binary
COPY . .
RUN cargo build --release --bin rune

# Minimal runtime image
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iptables \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/src/rune/target/release/rune /usr/local/bin/rune

VOLUME ["/root/.rune"]
EXPOSE 48123/tcp

ENTRYPOINT ["rune"]
CMD ["daemon", "run"]
