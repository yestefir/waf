FROM rust:1-bookworm AS build

WORKDIR /src
COPY . .
RUN cargo build --locked --release --bin waf

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 waf \
    && useradd --system --uid 10001 --gid waf --home-dir /nonexistent --shell /usr/sbin/nologin waf \
    && mkdir -p /var/lib/waf \
    && chown 10001:10001 /var/lib/waf

COPY --from=build /src/target/release/waf /usr/local/bin/waf
COPY --from=build /src/rules /opt/waf/rules
COPY --from=build /src/pages/challenge /opt/waf/pages/challenge

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/waf"]
CMD ["/etc/waf/waf.yml"]
