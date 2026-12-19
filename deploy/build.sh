#!/bin/sh
# Statisches musl-Binary für ein Ziel bauen, ohne eigene C-Toolchain (Zig übernimmt Compiler und Linker).
# Aufruf: deploy/build.sh <amd64|arm64>
# Voraussetzung: pip install cargo-zigbuild ziglang
set -eu
case "$1" in
  amd64) T=x86_64-unknown-linux-musl ;;
  arm64) T=aarch64-unknown-linux-musl ;;
  *) echo "Ziel unbekannt: $1" >&2; exit 2 ;;
esac
rustup target add "$T"
cargo zigbuild --release --locked --target "$T"
echo "target/$T/release/ostrich"
