# Native Build (amd64/arm64). ARMv6 (Pi Zero): siehe deploy/build-armv6.sh
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM alpine:3
COPY --from=build /src/target/release/ostrich /usr/local/bin/ostrich
USER 65534:65534
VOLUME /data
ENTRYPOINT ["/usr/local/bin/ostrich"]
CMD ["/data/ostrich.toml"]
