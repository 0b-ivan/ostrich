#!/bin/sh
# Statisches musl-Binary für ein Ziel bauen, ohne eigene C-Toolchain (Zig übernimmt Compiler und Linker).
# Aufruf: deploy/build.sh <amd64|arm64|armv6>
# Das Karten-Modul (Feature "map") fehlt im armv6-Build.
# Voraussetzung: pip install cargo-zigbuild ziglang
# armv6 = Raspberry Pi Zero (1. Gen). Wichtig: ring baut seinen C-Teil sonst als ARMv7 -> "Illegal instruction".
set -eu
FEATURES=""
case "$1" in
  amd64) T=x86_64-unknown-linux-musl ;;
  arm64) T=aarch64-unknown-linux-musl ;;
  armv6)
    T=arm-unknown-linux-musleabihf
    FEATURES="--no-default-features"
    export CFLAGS_arm_unknown_linux_musleabihf="-mcpu=arm1176jzf_s"
    export RUSTFLAGS="-C target-cpu=arm1176jzf-s ${RUSTFLAGS:-}"
    ;;
  *) echo "Ziel unbekannt: $1" >&2; exit 2 ;;
esac
rustup target add "$T"
cargo zigbuild --release --locked --target "$T" $FEATURES
echo "target/$T/release/ostrich"
