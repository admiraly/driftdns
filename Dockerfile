FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev tzdata
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
ARG VERSION=dev
RUN cargo build --locked --release

FROM scratch
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /src/target/release/driftdns /driftdns
USER 568:568
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/driftdns", "health"]
ENTRYPOINT ["/driftdns"]
