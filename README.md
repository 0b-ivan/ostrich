# Ostrich

Kopf in den Sand, Werbung weg. Selbst gehosteter DNS-Filter (DoH).

**Stand: Phase 0 (Spike).** DoH (GET + POST, HTTP/1.1 + h2), eine oder mehrere Blocklisten (Hosts, AdBlock `||domain^`, Domainliste), Allow/Deny, Gerät über den URL-Pfad (`/dns-query/<gerät>`), Upstream DoH (Quad9). Geblockt = NXDOMAIN. Query-Log (RAM-Ringpuffer plus Tagesdatei `data/log/log-JJJJ-MM-TT.ndjson.gz`, Retention, Zähler; `log_mode`, `log_retention_days` in der Config). Admin-Oberfläche (serverseitiges HTML, ohne JavaScript): Log, Regeln, Listen, Geräte. DoT (Port 853, Gerät aus dem SNI: `<gerät>.<dot_domain>`, braucht ein Wildcard-Zertifikat). Antwort-Cache (nach dem Filter, TTL-bewusst). Klassisches DNS auf Port 53 nur für erlaubte Netze (`dns_listen`, `dns_allow`). TLS wahlweise mit eigenen Dateien oder automatisch per Let's Encrypt mit Cloudflare DNS-01 (`acme_domain`, Wildcard), Erneuerung und Neuladen ohne Neustart.

## Oberfläche (Mockup)

> **Die Bilder zeigen ein Mockup mit Demo-Daten**, nicht die echte Oberfläche. Gebaut sind bisher Log, Regeln, Listen, Geräte und Einstellungen; die Karte und die Statistik fehlen noch.

| Log (Desktop) | Karte (Desktop) |
|---|---|
| ![Log, Desktop](docs/mockup-log-desktop.png) | ![Karte, Desktop](docs/mockup-karte-desktop.png) |

| Log (Handy) | Karte (Handy) |
|---|---|
| <img src="docs/mockup-log-handy.png" width="260" alt="Log, Handy"> | <img src="docs/mockup-karte-handy.png" width="260" alt="Karte, Handy"> |

## Admin-Oberfläche

- Lokal: `http://127.0.0.1:8080` (Benutzer `admin`, Passwort-Login). Beim ersten Start wird ein Passwort erzeugt und einmal im Log ausgegeben, oder du setzt `OSTRICH_ADMIN_PASSWORD`.
- Hinter Cloudflare Access: `access_listen`, `access_team`, `access_aud` in der Config setzen. Ostrich prüft das Access-JWT selbst (RS256, aud, iss, Ablauf).
- Regeln, Listen und Passwort-Hash liegen in `data/state.toml`. Die Werte `lists`, `allow`, `deny` aus der Config werden nur beim allerersten Start übernommen.

## Starten

```sh
cp deploy/ostrich.example.toml deploy/data/ostrich.toml   # anpassen, Zertifikat nach deploy/data legen
docker compose -f deploy/docker-compose.yml up --build
```

Lokal ohne Docker: `cargo run -- ostrich.toml`. Ohne `tls_cert` läuft Klartext-HTTP (Test).

Handy: Private DNS / DoH-URL `https://dns.example.com:8443/dns-query/mein-handy`. Browser-DoH (Firefox/Chrome) funktioniert mit derselben URL. Android „Privater DNS“: Hostname `mein-handy.dns.example.com` (DoT, `dot_listen = "0.0.0.0:853"` und `dot_domain` setzen).

Test: `curl --http2 -H 'content-type: application/dns-message' --data-binary @query.bin https://…/dns-query/x`

Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64|armv6` (Zig ersetzt die C-Toolchain, nichts weiter nötig). armv6 ist der Pi Zero.

Lizenz: AGPL-3.0.

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu ARMv6-Build mit Rauchtest unter QEMU (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64, arm64 und armv6, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.
