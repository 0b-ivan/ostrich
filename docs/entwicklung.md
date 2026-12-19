# Entwicklung

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: `deploy/docker-compose.yml` baut das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534).
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64` (Zig ersetzt die C-Toolchain).

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu Docker-Build mit Start (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64 und arm64, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.

