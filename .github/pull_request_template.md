## Was ändert sich

## Checkliste

- [ ] Ich habe die CLA (`CLA.md`) gelesen und stimme ihr zu (nur beim ersten Beitrag nötig, Satz siehe `CONTRIBUTING.md`)
- [ ] README, `docs/` und `CHANGELOG.md` (Abschnitt „Unveröffentlicht“) sind mitgepflegt
- [ ] Release: Version in `Cargo.toml`/`Cargo.lock` und Changelog-Abschnitt stehen in diesem PR (kein eigener Release-PR)
- [ ] Neue Config-Schlüssel stehen in `docs/konfiguration.md`, neue API-Pfade in `api::ROUTES`
- [ ] `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test` sind grün
- [ ] Sichtbare Änderung der Oberfläche: Bilder mit `python3 tests/shots.py` prüfen
