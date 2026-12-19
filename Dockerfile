# syntax=docker/dockerfile:1
# Native Build (amd64/arm64). Statische Binaries für andere Ziele: deploy/build.sh
# Die Abhängigkeiten stehen in einem eigenen Layer (nur Cargo.toml und Cargo.lock): Er wird vom Build-Cache
# (GitHub Actions: type=gha) wiederverwendet, bei Code-Änderungen wird nur Ostrich selbst übersetzt.
# Für das kleinste Binary: --build-arg LTO=true --build-arg CGU=1
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev build-base
ARG LTO=thin
ARG CGU=16
ENV CARGO_PROFILE_RELEASE_LTO=${LTO} CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CGU} CARGO_INCREMENTAL=0
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs \
    && cargo build --release --locked && rm -rf src
COPY build.rs ./
COPY src ./src
COPY assets ./assets
# touch: Die kopierten Dateien können älter sein als der Platzhalter-Build, dann würde Cargo nichts neu bauen.
# Der Commit steht erst hier, damit der Abhängigkeits-Layer davor im Cache bleibt.
ARG GIT_SHA=
ENV GIT_SHA=${GIT_SHA}
RUN touch build.rs src/main.rs src/lib.rs && cargo build --release --locked && cp target/release/ostrich /ostrich

FROM alpine:3
RUN apk add --no-cache tzdata
COPY --from=build /ostrich /usr/local/bin/ostrich
USER 65534:65534
VOLUME /data
ENTRYPOINT ["/usr/local/bin/ostrich"]
CMD ["/data/ostrich.toml"]
