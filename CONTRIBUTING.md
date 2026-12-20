# Mitmachen

Regeln und Ablauf stehen in [docs/entwicklung.md](docs/entwicklung.md), Abschnitt „Branches und Commits“.

## Lizenz und CLA

Ostrich steht unter der AGPL-3.0 und ist zusätzlich unter einer kommerziellen Lizenz erhältlich (Dual-Licensing). Deshalb brauchen Beiträge von Dritten eine Zustimmung zur [CLA](CLA.md): Schreibe in deinen ersten Pull Request den Satz „Ich habe die CLA (CLA.md) gelesen und stimme ihr für diesen und alle künftigen Beiträge zu.“ Du behältst das Urheberrecht, der Maintainer darf deinen Beitrag aber auch unter anderen Bedingungen lizenzieren. Ohne Zustimmung wird ein Pull Request nicht gemergt.

Kurz:

- Jedes Feature bekommt einen eigenen Branch von `main` und einen Pull Request gegen `main`. Direkt nach `main` wird nicht gepusht.
- Der Maintainer merkt den PR per „Squash and merge“, damit kommt jedes Feature als ein Commit. Die bestehende Historie bleibt unangetastet.
- Vor dem Pull Request: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Doku, README und CHANGELOG gehören in denselben Commit wie das Feature.
