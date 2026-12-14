# Build stage: static musl binary
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
    && strip target/release/blocklist-dns-resolver

# Runtime stage
FROM alpine:3
RUN apk add --no-cache ca-certificates curl \
    && adduser -D -H -u 10001 resolver \
    && mkdir -p /config /data \
    && chown resolver:resolver /data
COPY --from=build /src/target/release/blocklist-dns-resolver /usr/local/bin/
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/entrypoint
COPY --chmod=0755 docker/healthcheck.sh /usr/local/bin/healthcheck

ENV RESOLVE_INTERVAL=7200 \
    FETCH_INTERVAL=43200 \
    DNS_SERVER=1.1.1.1 \
    THREADS=50 \
    OUTPUT_FILE=blocklist.txt

USER 10001:10001
VOLUME ["/data"]
HEALTHCHECK --interval=60s --timeout=10s --start-period=15m --retries=3 \
    CMD ["/usr/local/bin/healthcheck"]
ENTRYPOINT ["/usr/local/bin/entrypoint"]
