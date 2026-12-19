# Entwicklung

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: `deploy/docker-compose.yml` baut das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534).
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64|armv6` (Zig ersetzt die C-Toolchain).
- **Raspberry Pi Zero (1. Gen, ARMv6):** `deploy/build.sh armv6` baut ohne Karten-Modul (`--no-default-features`) mit `-mcpu=arm1176jzf-s`. Ein Build ohne Karte für andere Ziele: `cargo build --release --no-default-features`. Der Lauf auf echter Hardware ist noch nicht gemessen (Emulation unter QEMU bestanden).

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu ARMv6-Build mit Rauchtest unter QEMU (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64, arm64 und armv6, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.

