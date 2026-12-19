#!/bin/sh
# Pi Zero (ARMv6, hard-float, musl). Wichtig: ring baut seinen C-Teil sonst als ARMv7 -> "Illegal instruction".
# Voraussetzung: Rust-Target arm-unknown-linux-musleabihf und ein passender musl-gcc (z. B. arm-linux-musleabihf-gcc).
set -eu
export CC_arm_unknown_linux_musleabihf="${CC_ARMV6:-arm-linux-musleabihf-gcc}"
export CFLAGS_arm_unknown_linux_musleabihf="-mcpu=arm1176jzf-s -mfloat-abi=hard"
export CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$CC_arm_unknown_linux_musleabihf"
rustup target add arm-unknown-linux-musleabihf
cargo build --release --locked --target arm-unknown-linux-musleabihf
echo "target/arm-unknown-linux-musleabihf/release/ostrich"
