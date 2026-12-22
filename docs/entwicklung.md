# Entwicklung

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: Das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534) baut die CI zum Image; `deploy/docker-compose.yml` zieht nur fertige Images und baut nie selbst. Lokal bauen: `docker build -t ostrich:dev .`.
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64` (Zig ersetzt die C-Toolchain).

Die Karte ist in beiden Binaries enthalten. Mit `map_enabled` oder in den Einstellungen schaltest du sie ein.

## Testen

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Die Integrationstests starten lokale Listener auf freien Ports. Zertifikate und Gerätezugänge entstehen für den jeweiligen Lauf. Der HTTP-Upstream läuft im Testprozess.

**Oberfläche** in Chromium, mit Python ab 3.11 in einer eigenen Umgebung. Die Bilder für 1280 und 390 Pixel liegen danach in `target/ui/`. Mit `CHROMIUM_PATH` kannst du ein vorhandenes Chromium auswählen.

Der Test schaltet die Karte über `/settings/save` ein und wieder aus. Dabei bleiben die Upstream-Felder weg. Die Standortdaten stammen aus einer kleinen lokalen Testdatei.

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

**DoQ mit unabhängigem Client:** `tests/doq.sh` startet das Debug-Binary mit Testzertifikat und fragt per `aioquic` (Python, ein anderer QUIC-Stack als Ostricks quinn) ab: Antwort, falscher Schlüssel. Der Test `doq_mit_echtem_quic_client` in `tests/doh.rs` deckt zusätzlich Streams, Protokollfehler und Schlüsselentzug mit einem quinn-Client ab.

```sh
cargo build --locked
python3 -m pip install aioquic==1.2.0
tests/doq.sh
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
cargo deny --locked check licenses advisories bans sources
```

`deny.toml` erlaubt nur freizügige Lizenzen (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode), weil Ostrich zusätzlich kommerziell lizenziert wird. Die Abdeckung hat nur eine Untergrenze gegen Rückschritt (45 % der Zeilen), kein Ziel.

**Clippy** läuft mit `-D warnings`. Dazu kommen ausgewählte Pedantic-Lints, sie stehen unter `[lints.clippy]` in `Cargo.toml`.

**Prüfungen in GitHub** (Namen für Pflicht-Checks im Ruleset):

| Name | Workflow |
|---|---|
| `Format, Clippy, Tests` | CI |
| `Abdeckung` | CI |
| `Oberfläche in Chromium` | CI |
| `DNS und DoH` | CI (10 s je Ziel) |
| `DoH und DoT im Container` | CI |
| `DoQ mit unabhängigem Client` | CI |
| `RustSec und Paketquellen` | Sicherheitsprüfung (Lizenzen, Lücken, Verbote, Quellen) |
| `CodeQL (rust)`, `CodeQL (actions)` | CodeQL |
| `Fuzzing dns`, `Fuzzing doh` | Fuzzing nachts (täglich, je 10 Minuten, nicht für PRs) |

**Cache-Treffer** im Release-Build messen. Der Test füllt den Cache über einen lokalen Upstream, wärmt mit insgesamt 100 Anfragen vor und misst 10.000 einzelne Aufrufe des Resolvers für denselben A-Eintrag. Karte und Query-Log sind aus. Statistik und Antwortprüfung laufen mit. Der Test prüft, dass nur eine Anfrage zum Upstream geht. Die Zeiten enthalten weder TLS noch HTTP.

```sh
cargo test --release --locked --test answers cache_treffer_messen -- --ignored --nocapture
```

Ziel auf Linux x86_64 bei freier CPU sind p50 unter 25 µs und p95 unter 80 µs. Drei Läufe auf derselben Maschine vergleichen. Die Werte gelten nur für diesen Test. Durchsatz mit mehreren Clients und Laufzeiten auf arm64 separat messen.

## Die Oberfläche übersetzen

Die Oberfläche ist deutsch und englisch. Der deutsche Text im Quelltext ist der Schlüssel des Katalogs (wie bei gettext), der englische steht in `src/i18n/en.tsv`, eine Zeile je Eintrag als `deutsch<TAB>english`, Zeilen mit `#` sind Kommentare. Die Datei wird per `include_str!` ins Binary gebaut, zur Laufzeit wird nichts geladen.

| Funktion | Verwendung |
|---|---|
| `tx("Text")` | einfacher Text, liefert Englisch oder das deutsche Original |
| `txf("Das sind {0} von {1}", &[&a, &b])` | Text mit Platzhaltern `{0}`, `{1}`, die Zahlen gehören nicht in den Schlüssel |
| `txh("<b>Text</b>")` | Text mit HTML, gleiche Regeln, liefert `String` |
| `txk("Text")` | nur als Marker in `const`/`static`-Tabellen (dort ist kein Funktionsaufruf erlaubt), bei der Ausgabe mit `tx()` übersetzen |
| `i18n::thousands(n)`, `i18n::dec(s)` | Zahlenformat (`1.234,5` oder `1,234.5`) |

Nicht übersetzt werden Meldungen der API, die Hilfe von `ostrich ctl`, Konsolen-Logs, Statusmeldungen des Updates und Fehlertexte des Anmeldeservers. Übersetzte Texte nie vergleichen (`if tx("x") == …`), sondern das deutsche Original.

`cargo test --lib i18n` durchsucht den Quelltext und schlägt bei **fehlenden** Schlüsseln, **überzähligen** Einträgen, Doppelten und falschen Platzhaltern fehl. Die CI führt ihn mit den übrigen Tests aus, ein neuer Text ohne Übersetzung kommt nicht durch. `tests/ui.py` lädt die Seiten zusätzlich auf Englisch und schlägt bei deutschen Resten an.

**Neue Sprache:** Variante in `Lang` (`src/i18n.rs`: `code`, `name`, `parse`, `from_accept`, `ALL`), eine weitere Katalogdatei neben `en.tsv`, den Test erweitern. Der Umschalter zeigt alle Sprachen aus `Lang::ALL` selbst.

## Doku pflegen

Regel: **Jeder Commit mit einer Funktion pflegt README, `docs/` und den Abschnitt „Unveröffentlicht“ im `CHANGELOG.md` mit.** README und Doku gibt es deutsch (maßgeblich) und englisch (`README.en.md`, `docs/en/`). Changelog, API-Referenz, Messwerte und Roadmap nur deutsch.

| Was | Befehl | Prüfung |
|---|---|---|
| API-Tabelle und `ostrich ctl`-Hilfe in `docs/api.md` | `UPDATE_DOCS=1 cargo test --test docs` (Marken `<!-- api:start -->` und `<!-- ctl:start -->`, Quelle `api::ROUTES` und `ctl::HELP`) | `cargo test` wird rot, wenn sie nicht stimmen. Ein Test stellt außerdem sicher, dass jeder Pfad in `api.rs` in `ROUTES` steht |
| Config-Schlüssel | von Hand in `docs/konfiguration.md` (und `docs/en/configuration.md`) | `cargo test` wird rot, wenn ein Schlüssel der Config dort fehlt |
| Version | `Cargo.toml`, Fußzeile, `--version`, Release-Tag, Badges | `cargo test` wird rot, wenn der Changelog keinen Abschnitt für die Version hat |
| Bilder in `docs/img` (deutsch) und `docs/img/en` (englisch) | `python3 tests/shots.py docs/img de` und `python3 tests/shots.py docs/img/en en` (der Docs-Workflow macht beides; Testinstanz mit Demodaten, Desktop 1280 px und Handy 390 px; Playwright, Chromium über `CHROMIUM_PATH`) | keine, die Bilder enthalten Uhrzeiten |

## Branches und Commits

- `main` ist Produktion. Jedes Feature entsteht auf einem eigenen Branch von `main` und kommt per Pull Request nach `main`. Direkt-Pushes nach `main` gibt es nicht.
- Der Maintainer merkt per „Squash and merge“, damit ist jedes Feature **ein** Commit. Die Zwischenschritte bleiben auf dem Feature-Branch.
- `staging` bleibt als Testzweig für das Image `staging`, ist aber kein Weg nach `main` mehr.
- Die bestehende Historie von `main` wird nicht umgeschrieben, sonst gehen Tags und Releases kaputt.
- Commits und Pull Requests tragen nur den Namen des Maintainers, ohne Zusatzzeilen von Werkzeugen.

## CI und Release

- Bei jedem PR und auf main laufen Format, Clippy und Tests. Der Docker-Job (längster Job) startet sofort, Playwright, Fuzzing, DoQ und Abdeckung laufen nach dem Check parallel. Der Docker-Build nutzt den Cache des Image-Workflows. Die CI hält die Bilder sieben Tage vor.
- Bei PRs mit Änderungen an Cargo.toml, Cargo.lock oder dem Prüfablauf selbst laufen zusätzlich Audit und Deny. Beide Workflows lassen sich auch von Hand starten.
- Der Workflow „Release-Tag“ legt bei neuer Version in `Cargo.toml` den Tag an und stößt den Release-Workflow an. Die Tests laufen parallel zum Build, das Image bekommt `latest` und `X.Y.Z` erst, wenn Tests und Rauchtest bestanden sind. Aus `main` kommt nur der Tag `main` (und die SHA), aus `staging` der Tag `staging`.
- Bei einem Tag `v*` baut die CI Binaries und ein Multi-Arch-Image für amd64 und arm64. Sie prüft beide Binaries per DoH, arm64 unter QEMU. Das Image liegt unter `ghcr.io/0b-ivan/ostrich`, die Archive und Prüfsummen im GitHub-Release.

## Versionen und Releases

- Versionen folgen SemVer. Die Version steht in `Cargo.toml`, die Änderungen in `CHANGELOG.md` (Abschnitt `## [X.Y.Z] – Datum`).
- Für ein Release: Version in `Cargo.toml` (und `Cargo.lock`) erhöhen und den Abschnitt im Changelog anlegen, **im Sammel-PR selbst**. Es gibt keinen eigenen Release-PR. Mit dem Merge des Sammel-PRs entsteht der Tag.
- Der Sammel-PR lässt sich mit „Enable auto-merge“ (Squash) freigeben: Er wird gemergt, sobald alle Pflicht-Checks grün sind. Das setzt „Allow auto-merge“ in den Repository-Einstellungen voraus. Weil die Regel „Branch muss aktuell sein“ gilt, bleibt ein PR hängen, wenn `main` inzwischen weitergezogen ist: Dann „Update branch“ drücken.
- Der Workflow `release-tag.yml` legt bei jedem Push auf `main` automatisch den Tag `vX.Y.Z` und das GitHub-Release mit den Notizen aus dem Changelog an, falls es den Tag noch nicht gibt, und stößt den Release-Workflow an. Der baut Binaries und das Image (`X.Y.Z`, `X.Y`, `latest`) nach Tests und Rauchtest.
- `ostrich --version` und die Fußzeile der Oberfläche zeigen Version und Commit.

## Abhängigkeiten

- Dependabot (`.github/dependabot.yml`) öffnet Pull-Requests gegen `staging`: Cargo wöchentlich (Minor/Patch gesammelt, höchstens 3 offen), GitHub Actions und Docker-Images monatlich.
- `Sicherheitsprüfung` (`audit.yml`) läuft `cargo audit` bei Änderungen an `Cargo.lock` und täglich. Bekannte Lücken oder nicht mehr gepflegte Pakete lassen den Lauf rot werden.
- In den Repo-Einstellungen (Settings > Advanced Security) müssen „Dependabot alerts“ und „Dependabot security updates“ eingeschaltet sein. Security-Updates kommen dann sofort und unabhängig vom Wochenplan.
