# Build from the repository's root: docker build -f connguard/deploy/container/Dockerfile -t connguard .
FROM rust:1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake clang pkg-config libpcap-dev
WORKDIR /src
COPY . .
RUN cd connguard && cargo build --locked --release

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libpcap0.8t64 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/connguard/target/release/axum-static-https /usr/local/bin/connguard
COPY connguard/static-web /opt/connguard/static-web
COPY LICENSE NOTICE /opt/connguard/
# Mounted: ssl/ and geoip/, read only. Written: the volume's guard.json, its history and the key.
RUN mkdir -p /var/lib/connguard && cd /var/lib/connguard && \
    ln -s /opt/connguard/static-web static-web && ln -s /run/connguard/ssl ssl && ln -s /run/connguard/geoip geoip
WORKDIR /var/lib/connguard
VOLUME /var/lib/connguard
ENTRYPOINT ["connguard"]
