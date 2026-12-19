# syntax=docker/dockerfile:1
# Native Build (amd64/arm64). Statische Binaries für alle Ziele (auch ARMv6): deploy/build.sh
# Schnell bei Code-Änderungen: Cache-Mounts für Registry und target, dazu thin-LTO.
# Für das kleinste Binary: --build-arg LTO=true --build-arg CGU=1
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev build-base
ARG LTO=thin
ARG CGU=16
ENV CARGO_PROFILE_RELEASE_LTO=${LTO} CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CGU}
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/ostrich /ostrich

FROM alpine:3
RUN apk add --no-cache tzdata
COPY --from=build /ostrich /usr/local/bin/ostrich
USER 65534:65534
VOLUME /data
ENTRYPOINT ["/usr/local/bin/ostrich"]
CMD ["/data/ostrich.toml"]
