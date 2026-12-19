# Entwicklung

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: `deploy/docker-compose.yml` baut das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534).
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64|armv6` (Zig ersetzt die C-Toolchain).
- **Raspberry Pi Zero (1. Gen, ARMv6):** `deploy/build.sh armv6` baut ohne Karten-Modul (`--no-default-features`) mit `-mcpu=arm1176jzf-s`. Ein Build ohne Karte für andere Ziele: `cargo build --release --no-default-features`. Der Lauf auf echter Hardware ist noch nicht gemessen (Emulation unter QEMU bestanden).

## Testen

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo test --locked --no-default-features
```

Die Integrationstests starten lokale Listener auf freien Ports. Zertifikate und Gerätezugänge entstehen für den jeweiligen Lauf. Der HTTP-Upstream läuft im Testprozess.

**Oberfläche** in Chromium, mit Python ab 3.11 in einer eigenen Umgebung. Die Bilder für 1280 und 390 Pixel liegen danach in `target/ui/`. Mit `CHROMIUM_PATH` kannst du ein vorhandenes Chromium auswählen.

```sh
cargo build --locked
python3 -m pip install playwright==1.62.0
python3 -m playwright install chromium
python3 tests/ui.py
```

**Container** mit Docker Compose v2 und OpenSSL. Das Skript startet ein eigenes internes Netz mit Testdaten. Es wartet auf den Healthcheck, prüft von einem zweiten Container aus DoH, DoT und Metriken und räumt danach auf. Es veröffentlicht keine Ports.

```sh
docker build -t ostrich:ci .
tests/system.sh
```

**Fuzzing** unter Linux auf x86_64. Die beiden Ziele laufen ohne Netz. Korpus und Fehlerfälle bleiben lokal unter `fuzz/`.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
for target in dns doh; do
  cargo +nightly fuzz run --dev --target x86_64-unknown-linux-gnu "$target" -- -max_total_time=10 -max_len=6000
done
```

**Abdeckung und Abhängigkeiten** mit `cargo-llvm-cov`, `cargo-audit` und `cargo-deny`.

```sh
rustup component add llvm-tools-preview
cargo llvm-cov --locked --summary-only
cargo audit
cargo deny --locked check advisories bans sources
```

**Cache-Treffer** im Release-Build messen. Der Test füllt den Cache über einen lokalen Upstream, wärmt mit insgesamt 100 Anfragen vor und misst 10.000 einzelne Aufrufe des Resolvers für denselben A-Eintrag. Karte und Query-Log sind aus. Statistik und Antwortprüfung laufen mit. Der Test prüft, dass nur eine Anfrage zum Upstream geht. Die Zeiten enthalten weder TLS noch HTTP.

```sh
cargo test --release --locked --test answers cache_treffer_messen -- --ignored --nocapture
```

Ziel auf Linux x86_64 bei freier CPU sind p50 unter 25 µs und p95 unter 80 µs. Drei Läufe auf derselben Maschine vergleichen. Die Werte gelten nur für diesen Test. Den Durchsatz mit mehreren Clients und die Laufzeit auf dem Pi separat messen.

## CI und Release

- Bei jedem PR und auf main laufen Format, Clippy und Tests mit und ohne Karte. Danach laufen ARMv6 mit QEMU, Compose, Playwright, Fuzzing und Abdeckung parallel. Die CI hält die Bilder sieben Tage vor.
- Bei PRs mit Änderungen an Cargo.toml, Cargo.lock oder dem Prüfablauf selbst laufen zusätzlich Audit und Deny. Beide Workflows lassen sich auch von Hand starten.
- Bei einem Tag `v*`: Binaries für amd64, arm64 und armv6, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.

