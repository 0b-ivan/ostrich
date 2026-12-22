# Development

German original: [docs/entwicklung.md](../entwicklung.md). If they differ, the German one is the reference.

## Building

- Development: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: the `Dockerfile` (Alpine, musl, runs as user 65534) is built into the image by CI; `deploy/docker-compose.yml` only pulls finished images and never builds. Build locally: `docker build -t ostrich:dev .`.
- Static binaries: `pip install cargo-zigbuild ziglang`, then `deploy/build.sh amd64|arm64` (Zig replaces the C toolchain).

The map is part of both binaries. You switch it on with `map_enabled` or in the settings.

## Testing

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The integration tests start local listeners on free ports. Certificates and device accesses are created for each run. The HTTP upstream runs inside the test process.

**Interface** in Chromium, with Python 3.11 or newer in its own environment. The images for 1280 and 390 pixels end up in `target/ui/` afterwards. With `CHROMIUM_PATH` you can pick an existing Chromium.

The test switches the map on and off through `/settings/save`, leaving out the upstream fields. The location data comes from a small local test file. It runs the whole interface in German (`de-DE`), once more in English (`en-US`, checks that no German text remains and that the DE/EN switch is saved) and checks `prefers-reduced-motion`.

```sh
cargo build --locked
python3 -m pip install playwright==1.62.0
python3 -m playwright install chromium
python3 tests/ui.py
```

**Container** with Docker Compose v2 and OpenSSL. The script starts its own internal network with test data. It waits for the health check, checks DoH, DoT and metrics from a second container and cleans up afterwards. It publishes no ports.

```sh
docker build -t ostrich:ci .
tests/system.sh
```

**DoQ with an independent client:** `tests/doq.sh` starts the debug binary with a test certificate and queries it with `aioquic` (Python, a different QUIC stack from Ostrich's quinn): answer, wrong key. The test `doq_mit_echtem_quic_client` in `tests/doh.rs` also covers streams, protocol errors and key revocation with a quinn client.

```sh
cargo build --locked
python3 -m pip install aioquic==1.2.0
tests/doq.sh
```

**Fuzzing** on Linux x86_64. The two targets run without network. Corpus and failure cases stay local under `fuzz/`.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
for target in dns doh; do
  cargo +nightly fuzz run --dev --target x86_64-unknown-linux-gnu "$target" -- -max_total_time=10 -max_len=6000
done
```

**Coverage and dependencies** with `cargo-llvm-cov`, `cargo-audit` and `cargo-deny`.

```sh
rustup component add llvm-tools-preview
cargo llvm-cov --locked --summary-only
cargo audit
cargo deny --locked check licenses advisories bans sources
```

`deny.toml` only allows permissive licences (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode), because Ostrich is additionally licensed commercially. Coverage only has a lower bound against regressions (45 % of lines), no target.

**Clippy** runs with `-D warnings`. Selected pedantic lints come on top, listed under `[lints.clippy]` in `Cargo.toml`.

**Checks in GitHub** (names for required checks in the ruleset):

| Name | Workflow |
|---|---|
| `Format, Clippy, Tests` | CI |
| `Abdeckung` | CI |
| `Oberfläche in Chromium` | CI |
| `DNS und DoH` | CI (10 s per target) |
| `DoH und DoT im Container` | CI |
| `DoQ mit unabhängigem Client` | CI |
| `RustSec und Paketquellen` | security check (licences, advisories, bans, sources) |
| `CodeQL (rust)`, `CodeQL (actions)` | CodeQL |
| `Fuzzing dns`, `Fuzzing doh` | nightly fuzzing (daily, 10 minutes each, not for PRs) |

(The check names stay German because they are fixed in the ruleset.)

**Cache hits** are measured in the release build. The test fills the cache through a local upstream, warms up with 100 queries in total and measures 10,000 single calls of the resolver for the same A entry. Map and query log are off. Statistics and answer check run along. The test verifies that only one query goes to the upstream. The times include neither TLS nor HTTP.

```sh
cargo test --release --locked --test answers cache_treffer_messen -- --ignored --nocapture
```

The target on Linux x86_64 with a free CPU is p50 under 25 µs and p95 under 80 µs. Compare three runs on the same machine. The values only apply to this test. Measure throughput with several clients and run times on arm64 separately.

## Translating the interface

The interface is German and English. The German text in the source code is the key of the catalogue (as in gettext), the English text sits in `src/i18n/en.tsv`, one entry per line as `german<TAB>english`; lines starting with `#` are comments. The file is compiled into the binary (`include_str!`), so nothing is loaded at run time.

Rules for code that produces text:

| Function | Use |
|---|---|
| `tx("Text")` | plain text, returns the English text or the German original |
| `txf("Das sind {0} von {1}", &[&a, &b])` | text with placeholders `{0}`, `{1}`; the numbers are not part of the key |
| `txh("<b>Text</b>")` | text with HTML, same rules, returns a `String` |
| `txk("Text")` | only to mark a text in a `const` or `static` table (a function call is not allowed there); translate with `tx()` when printing |
| `i18n::thousands(n)`, `i18n::dec(s)` | number formats (`1,234.5` or `1.234,5`) |

Do not translate: API messages, `ostrich ctl` help, console logs, update status messages and error texts of the login server. They stay German, so that log files and scripts remain stable. Do not compare translated text (`if tx("x") == …`), compare the German original.

The test `cargo test --lib i18n` scans the source and fails for **missing** keys (German text without an entry), **surplus** keys (entries nobody uses), duplicates and wrong placeholders. CI runs it with all the other tests, so a new text without a translation does not get through. `tests/ui.py` also loads the pages in English and fails if German text remains.

**Adding a language:** add a variant to `Lang` in `src/i18n.rs` (`code`, `name`, `parse`, `from_accept`, `ALL`), a second catalogue file next to `en.tsv` and extend the test. The switch in the interface shows every language of `Lang::ALL` by itself. The choice order stays the same: saved choice, cookie `ostrich_lang`, `Accept-Language`.

## Keeping the docs up to date

Rule: **every commit with a feature also updates the README, `docs/` and the “Unveröffentlicht” section of `CHANGELOG.md`.** README and docs exist in German (reference) and English (`README.en.md`, `docs/en/`). The changelog and the API reference are German only.

| What | Command | Check |
|---|---|---|
| API table and `ostrich ctl` help in `docs/api.md` | `UPDATE_DOCS=1 cargo test --test docs` (markers `<!-- api:start -->` and `<!-- ctl:start -->`, source `api::ROUTES` and `ctl::HELP`) | `cargo test` fails if they are wrong. A test also makes sure every path in `api.rs` is in `ROUTES` |
| Config keys | by hand in `docs/konfiguration.md` (and `docs/en/configuration.md`) | `cargo test` fails if a config key is missing there |
| Version | `Cargo.toml`, footer, `--version`, release tag, badges | `cargo test` fails if the changelog has no section for the version |
| Images in `docs/img` (German) and `docs/img/en` (English) | `python3 tests/shots.py docs/img de` and `python3 tests/shots.py docs/img/en en` (test instance with demo data, desktop 1280 px and phone 390 px; Playwright, Chromium via `CHROMIUM_PATH`). The docs workflow does both. | none, the images contain times |

## Branches and commits

- `main` is production. Every feature is made on its own branch from `main` and comes to `main` through a pull request. There are no direct pushes to `main`.
- The maintainer merges with “Squash and merge”, so every feature is **one** commit. The intermediate steps stay on the feature branch.
- `staging` stays as a test branch for the image `staging`, but is no longer a way to `main`.
- The existing history of `main` is not rewritten, otherwise tags and releases break.
- Commits and pull requests carry only the maintainer's name, without extra lines from tools.

## CI and release

- On every PR and on main, format, Clippy and tests run. The Docker job (the longest) starts immediately, Playwright, fuzzing, DoQ and coverage run in parallel after the check. The Docker build uses the cache of the image workflow. CI keeps the images for seven days.
- For PRs that change Cargo.toml, Cargo.lock or the check pipeline itself, audit and deny run as well. Both workflows can also be started by hand.
- The workflow “Release-Tag” creates the tag when `Cargo.toml` has a new version and triggers the release workflow. The tests run in parallel with the build, the image only gets `latest` and `X.Y.Z` once tests and smoke test have passed. From `main` only the tag `main` (and the SHA) comes out, from `staging` the tag `staging`.
- On a tag `v*` CI builds binaries and a multi-arch image for amd64 and arm64. It checks both binaries through DoH, arm64 under QEMU. The image is at `ghcr.io/0b-ivan/ostrich`, the archives and checksums in the GitHub release.

## Versions and releases

- Versions follow SemVer. The version is in `Cargo.toml`, the changes in `CHANGELOG.md` (section `## [X.Y.Z] – date`).
- For a release: raise the version in `Cargo.toml` (and `Cargo.lock`) and create the changelog section **in the collective PR itself**. There is no separate release PR. Merging the collective PR creates the tag.
- The collective PR can be released with “Enable auto-merge” (squash): it merges as soon as all required checks are green. This needs “Allow auto-merge” in the repository settings. Because the rule “branch must be up to date” applies, a PR stalls if `main` has moved on: press “Update branch”.
- On every push to `main` the workflow `release-tag.yml` automatically creates the tag `vX.Y.Z` and the GitHub release with the notes from the changelog, if the tag does not exist yet, and triggers the release workflow. That builds binaries and the image (`X.Y.Z`, `X.Y`, `latest`) after tests and smoke test.
- `ostrich --version` and the footer of the interface show version and commit.

## Dependencies

- Dependabot (`.github/dependabot.yml`) opens pull requests against `staging`: Cargo weekly (minor/patch grouped, at most 3 open), GitHub Actions and Docker images monthly.
- `Sicherheitsprüfung` (`audit.yml`) runs `cargo audit` on changes to `Cargo.lock` and daily. Known advisories or unmaintained packages turn the run red.
- In the repository settings (Settings > Advanced Security) “Dependabot alerts” and “Dependabot security updates” must be switched on. Security updates then arrive immediately, independent of the weekly schedule.
