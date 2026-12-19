# Entwicklung

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: `deploy/docker-compose.yml` baut das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534).
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64` (Zig ersetzt die C-Toolchain).

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu Docker-Build mit Start (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64 und arm64, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.


## Versionen und Releases

- Versionen folgen SemVer. Die Version steht in `Cargo.toml`, die Änderungen in `CHANGELOG.md` (Abschnitt `## [X.Y.Z] – Datum`).
- Für ein Release: Version in `Cargo.toml` (und `Cargo.lock`) erhöhen und den Abschnitt im Changelog anlegen, dann nach `main`.
- Der Workflow `release-tag.yml` legt bei jedem Push auf `main` automatisch den Tag `vX.Y.Z` und das GitHub-Release mit den Notizen aus dem Changelog an, falls es den Tag noch nicht gibt. Das Image bekommt zusätzlich das Tag `vX.Y.Z`.
- `ostrich --version` und die Fußzeile der Oberfläche zeigen Version und Commit.

## Abhängigkeiten

- Dependabot (`.github/dependabot.yml`) öffnet Pull-Requests gegen `staging`: Cargo wöchentlich (Minor/Patch gesammelt, höchstens 3 offen), GitHub Actions und Docker-Images monatlich.
- `Sicherheitsprüfung` (`audit.yml`) läuft `cargo audit` bei Änderungen an `Cargo.lock` und täglich. Bekannte Lücken oder nicht mehr gepflegte Pakete lassen den Lauf rot werden.
- In den Repo-Einstellungen (Settings > Advanced Security) müssen „Dependabot alerts“ und „Dependabot security updates“ eingeschaltet sein. Security-Updates kommen dann sofort und unabhängig vom Wochenplan.
