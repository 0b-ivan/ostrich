# Native Build (amd64/arm64). Statische Binaries für alle Ziele (auch ARMv6): deploy/build.sh
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN cargo build --release --locked

FROM alpine:3
RUN apk add --no-cache tzdata
COPY --from=build /src/target/release/ostrich /usr/local/bin/ostrich
USER 65534:65534
VOLUME /data
ENTRYPOINT ["/usr/local/bin/ostrich"]
CMD ["/data/ostrich.toml"]
