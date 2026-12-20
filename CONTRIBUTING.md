# Mitmachen

Regeln und Ablauf stehen in [docs/entwicklung.md](docs/entwicklung.md), Abschnitt „Branches und Commits“.

Kurz:

- Pull Requests gehen gegen `staging`, nie direkt gegen `main`.
- Nach `main` kommt jedes Feature als ein Squash-Commit. Die bestehende Historie bleibt unangetastet.
- Vor dem Pull Request: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Doku, README und CHANGELOG gehören in denselben Commit wie das Feature.
