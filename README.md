# Ostrich

Kopf in den Sand, Werbung weg. Ein selbst gehosteter DNS-Filter mit DoH und DoT, geschrieben in Rust. Ein einziges Binary, ein Container, läuft vom großen Server bis zum Raspberry Pi Zero.

Ostrich beantwortet DNS-Anfragen deiner Geräte, blockt Werbung, Tracker und Schadseiten per Blockliste und leitet den Rest verschlüsselt an einen Upstream (Standard Quad9) weiter. Jedes Gerät erkennt Ostrich an seinem Namen in der Adresse und führt es im Log und in der Statistik getrennt.

Gedacht ist es für **einen** Betreiber mit eigenen Geräten, nicht als Dienst für Fremde. Es gibt einen Admin-Nutzer, keine Mandanten.

## Funktionen

- **Protokolle:** DoH (RFC 8484, GET und POST, HTTP/1.1 und h2), DoT (RFC 7858), klassisches DNS auf Port 53 nur für erlaubte Netze.
- **Filter:** Blocklisten (Hosts, AdBlock `||domain^`, reine Domainlisten) mit automatischem Update, Allow- und Denylist, jeweils inklusive Subdomains. Reihenfolge: Allow, Deny, Listen. Die Antwort bei Block ist einstellbar (NXDOMAIN, 0.0.0.0, REFUSED).
- **Antwortprüfung:** CNAME-Tarnung, HTTPS/SVCB-Ziele und DNS-Rebinding werden geprüft, auch bei Cache-Treffern.
- **Schnell:** Antwort-Cache mit Serve-Stale, Prefetch und Vorwärmen. Cache-Treffer brauchen rund 1 bis 2 ms (siehe [Messwerte](docs/messwerte.md)).
- **Ausfallsicherung:** Mehrere Upstreams, ein ausgefallener wird übersprungen. `/healthz` meldet 503, wenn kein Upstream erreichbar ist.
- **Geräte:** Name im DoH-Pfad oder im DoT-Hostnamen, nur für Log und Statistik. Ein Schlüssel in der Adresse schützt vor fremder Mitbenutzung (rotierbar).
- **Query-Log:** RAM-Ringpuffer plus Tagesdatei (NDJSON, gzip), Umfang und Aufbewahrung einstellbar, abschaltbar.
- **Statistik:** Zähler, Zeitverlauf, Antwortzeiten (Median und p95, getrennt nach Cache und Upstream), Top-Domains, Geräte.
- **Karte:** Live-Weltkarte der Anfragen nach Standort der Zielserver, abschaltbar.
- **Bedienung:** Web-Oberfläche (serverseitiges HTML, wenig JavaScript, am Handy nutzbar), REST-API, Kommandozeile `ostrich ctl`, Prometheus-Metriken.
- **Einrichtung:** iPhone-Profil per Download oder QR-Code, Android per „Privater DNS“ (DoT).
- **TLS:** eigene Zertifikate oder automatisch per Let's Encrypt mit DNS-01 über Cloudflare (Wildcard).

Nicht dabei, mit Absicht: DHCP, autoritativer DNS, Mandanten, Rollen, Kategorien und Zeitpläne (kommen später, siehe Roadmap in den Projektnotizen).

## Schnellstart (Docker Compose)

Voraussetzung: ein Server mit Docker, eine Domain, deren DNS bei Cloudflare liegt (für das Wildcard-Zertifikat), und ein Cloudflare-API-Token mit Zone:Read und DNS:Edit.

```sh
git clone https://github.com/0b-ivan/ostrich && cd ostrich/deploy
mkdir -p data
cp hetzner.example.toml data/ostrich.toml      # DOMAIN und DEINE@MAIL ersetzen
echo 'CLOUDFLARE_API_TOKEN=...' > .env        # optional: OSTRICH_ADMIN_PASSWORD=...
docker compose up -d --build
docker compose logs ostrich | grep ADMIN-LOGIN # Passwort, nur beim ersten Start sichtbar (ohne OSTRICH_ADMIN_PASSWORD)
```

1. Erst mit `acme_directory = "staging"` testen, dann die Zeile löschen und neu starten.
2. DNS: `dns.example.com` und `*.dns.example.com` als A-Eintrag auf den Server, ohne Cloudflare-Proxy.
3. Admin-Oberfläche: `http://127.0.0.1:8080` (per SSH-Tunnel) oder hinter einem Reverse-Proxy, siehe [Betrieb](docs/betrieb.md).
4. Unter „Einstellungen“ steht die DoH-Adresse `https://dns.example.com/dns-query/<schlüssel>/<gerät>` und der DoT-Hostname `<gerät>--<schlüssel>.dns.example.com`.

Das Compose-File läuft mit `network_mode: host`, ohne Root-Rechte außer `NET_BIND_SERVICE`, mit schreibgeschütztem Dateisystem. Ports und Weiterleitung hinter einem bestehenden Reverse-Proxy: [Betrieb](docs/betrieb.md).

Ohne Docker: `cargo run --release -- ostrich.toml`. Ohne `tls_cert` und `acme_domain` läuft DoH als Klartext-HTTP (nur für Tests oder hinter einem Reverse-Proxy).

## Geräte einrichten

- **iPhone/iPad:** Einstellungen → „iPhone einrichten“ (Gerätename eintragen). Entweder das Profil laden oder „QR-Code zeigen“ und mit der Kamera scannen. Der Link gilt 10 Minuten und nur einmal. Danach in Safari das Profil zulassen, in den Einstellungen oben auf „Profil geladen“ tippen und installieren. Das Profil nutzt DoH.
- **Android:** Einstellungen → Netzwerk → Privates DNS → Hostname `handy--<schlüssel>.dns.example.com`. Braucht `dot_listen` und `dot_domain` in der Config.
- **Browser (Firefox/Chrome):** DoH-Adresse `https://dns.example.com/dns-query/<schlüssel>/laptop` eintragen.

iOS hat keinen DNS-Fallback: Fällt Ostrich aus, ist das Internet auf dem Gerät weg. Plane deshalb ein Monitoring auf `/healthz` und einen zweiten Upstream ein.

## Oberfläche (Mockup)

> **Die Bilder zeigen ein Mockup mit Demo-Daten**, nicht die echte Oberfläche. Gebaut sind inzwischen alle sieben Seiten (Log, Karte, Regeln, Listen, Geräte, Statistik, Einstellungen). Die Bilder zeigen noch das Mockup.

| Log (Desktop) | Karte (Desktop) |
|---|---|
| ![Log, Desktop](docs/mockup-log-desktop.png) | ![Karte, Desktop](docs/mockup-karte-desktop.png) |

| Log (Handy) | Karte (Handy) |
|---|---|
| <img src="docs/mockup-log-handy.png" width="260" alt="Log, Handy"> | <img src="docs/mockup-karte-handy.png" width="260" alt="Karte, Handy"> |

## Konfiguration

Alle Optionen stehen kommentiert in `deploy/ostrich.example.toml`. Werte, die du in der Oberfläche änderst (Block-Antwort, Log, Karte, Upstream, Regeln, Listen, Passwort), landen in `data/state.toml` und übersteuern die Config. Die Werte `lists`, `allow`, `deny` der Config gelten nur beim allerersten Start.

| Option | Standard | Bedeutung |
|---|---|---|
| `listen` | `0.0.0.0:8443` | DoH-Listener (HTTPS, mit `tls_cert`/`acme_domain`, sonst Klartext) |
| `tls_cert`, `tls_key` | – | eigenes Zertifikat (PEM) |
| `acme_domain`, `acme_email`, `acme_directory` | – | Let's Encrypt per DNS-01 (Wildcard), `staging` zum Testen; Token in `CLOUDFLARE_API_TOKEN` |
| `dot_listen`, `dot_domain` | aus | DoT (Port 853), Hostname `<gerät>--<schlüssel>.<dot_domain>`, braucht Wildcard-Zertifikat |
| `dns_listen`, `dns_allow` | aus | klassisches DNS, nur für die erlaubten Netze (Standard Loopback und private Netze) |
| `trusted_proxies` | Loopback, private Netze | Reverse-Proxys, deren `X-Forwarded-For` für die Client-Adresse gilt |
| `upstream` | Quad9 (DoH) | erster Upstream, nur `https://` |
| `upstream_fallback` | leer | Ausweich-Upstreams der Reihe nach, wenn der erste ausfällt |
| `data_dir` | `/data` | Zustand, Listen, Log, Statistik, Cache |
| `lists`, `list_update_hours` | leer, 24 | Blocklisten (URL oder Pfad), Update-Intervall |
| `allow`, `deny` | leer | Start-Regeln (nur beim ersten Start) |
| `cache_size` | 4096 | Einträge im Antwort-Cache (0 = aus) |
| `serve_stale_hours` | 24 | abgelaufene Antworten so lange noch liefern (0 = aus) |
| `preheat_top` | 500 | nach dem Start so viele der meistgefragten Domains vorab auflösen (0 = aus) |
| `prefetch_max` | 4 | gleichzeitige Erneuerungen im Hintergrund (0 = aus) |
| `rebinding_protection`, `local_zones` | an, lokale Zonen | private Adressen für öffentliche Namen verwerfen, Ausnahmen |
| `admin_listen`, `admin_user` | `127.0.0.1:8080`, `admin` | Admin-Oberfläche mit Passwort-Login (mehrere Adressen möglich) |
| `access_listen`, `access_team`, `access_aud` | aus | Admin hinter Cloudflare Access (JWT-Prüfung statt Login) |
| `api_token` | leer = aus | Bearer-Token der REST-API, mindestens 32 Zeichen |
| `metrics_token` | leer = aus | Bearer-Token für `/metrics` |
| `timezone` | `TZ` oder UTC | Zeitzone für Log und Statistik, z. B. `Europe/Berlin` |
| `log_mode`, `log_retention_days`, `log_ring` | `alles`, 7, 2000 | Umfang (`aus`/`geblockt`/`alles`), Aufbewahrung, RAM-Puffer |
| `map_enabled`, `map_db_url`, `public_host`, `server_lat/lon/name` | aus | Karte (nur im Build mit Feature `map`) |

Umgebungsvariablen: `CLOUDFLARE_API_TOKEN`, `OSTRICH_ADMIN_PASSWORD` (sonst wird beim ersten Start ein Passwort erzeugt und einmal ins Log geschrieben), `TZ`.

## Admin-Oberfläche

- Lokal: `http://127.0.0.1:8080` mit Passwort-Login, Sperre nach mehreren Fehlversuchen, Secure-Cookie hinter HTTPS-Proxy.
- Hinter Cloudflare Access: `access_listen`, `access_team`, `access_aud` setzen. Ostrich prüft das Access-JWT selbst.
- Seiten: Log (mit Detailansicht und Live-Schalter), Karte, Regeln, Listen, Geräte, Statistik, Einstellungen.

## REST-API und CLI

`/api/v1/` auf dem Admin-Port, nur mit `api_token` (mindestens 32 Zeichen) als `Authorization: Bearer`. Ohne gültiges Token antwortet jeder Pfad mit 404.

| Aufruf | Zweck |
|---|---|
| `GET /api/v1/status` | Zähler von heute |
| `GET /api/v1/stats?days=1..30` | Zähler und Top-Domains |
| `GET /api/v1/log?limit=n` | letzte Anfragen |
| `GET /api/v1/rules` | Regeln |
| `POST /api/v1/rules` | `{"kind":"allow\|deny","pattern":"x.com"}` |
| `DELETE /api/v1/rules?pattern=x.com` | Regel löschen |
| `GET /api/v1/lists` | Listen mit Status |
| `POST /api/v1/lists` | `{"name":"…","url":"https://…"}` |
| `DELETE /api/v1/lists?url=…` | Liste entfernen |
| `POST /api/v1/lists/toggle` | `{"url":"…"}` |
| `POST /api/v1/lists/reload` | Listen neu laden |

Kommandozeile (im selben Binary):

```sh
export OSTRICH_TOKEN=<api_token> OSTRICH_URL=http://127.0.0.1:8080
ostrich ctl status
ostrich ctl deny ads.example.com
ostrich ctl allow shop.example.com
ostrich ctl rules
ostrich ctl list-add hagezi https://example.org/liste.txt
ostrich ctl log 20
ostrich ctl --json stats 7
```

Im Container: `docker compose exec -e OSTRICH_TOKEN=... ostrich ostrich ctl rules`.

## Monitoring

- `GET /healthz` auf dem DoH-Port: 200 `ok`, oder 503 `upstream down`, wenn kein Upstream erreichbar ist. Das ist die Adresse für externe Überwachung (UptimeRobot, Uptime Kuma, Blackbox-Exporter).
- `GET /metrics` auf dem Admin-Port im Prometheus-Format, nur mit `metrics_token` als Bearer (sonst 404). Enthält Tageszähler (Anfragen, Blocks, Cache-Treffer, Upstream-Fehler, veraltet gelieferte, vorab erneuerte) und die Einträge je Liste.
- Die Statistik-Seite zeigt Upstream-Zustand und Antwortzeiten.

## Upstream

Einstellungen → „Upstream“ (zwei Zeilen, Upstream und Ausweichziel, je mit Zustand und letzter Antwortzeit): Voreinstellung (Quad9, Cloudflare Security, Cloudflare, NextDNS) oder eigene `https://`-DoH-Adresse, dazu ein Ausweichziel. Vor dem Speichern geht eine Testanfrage an jede Adresse. Die Änderung gilt sofort. Fällt der erste Upstream aus, wird er 30 s übersprungen (Timeout mit Ausweichziel 2 s). Jeder Upstream sieht jede Domain, die du aufrufst.

## Bauen

- Entwicklung: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`.
- Container: `deploy/docker-compose.yml` baut das `Dockerfile` (Alpine, musl, läuft als Nutzer 65534).
- Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64|armv6` (Zig ersetzt die C-Toolchain).
- **Raspberry Pi Zero (1. Gen, ARMv6):** `deploy/build.sh armv6` baut ohne Karten-Modul (`--no-default-features`) mit `-mcpu=arm1176jzf-s`. Ein Build ohne Karte für andere Ziele: `cargo build --release --no-default-features`. Der Lauf auf echter Hardware ist noch nicht gemessen (Emulation unter QEMU bestanden).

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu ARMv6-Build mit Rauchtest unter QEMU (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64, arm64 und armv6, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.

## Weitere Dokumentation

- [Architektur](docs/architektur.md): Ablauf einer Anfrage, Filter, Cache, Antwortprüfung, Log und Statistik, Karte
- [Betrieb](docs/betrieb.md): Reverse-Proxy (Caddy), Ports, Sicherheit, Updates, Sicherung
- [Messwerte](docs/messwerte.md): Antwortzeiten und Ressourcen

## Lizenz

AGPL-3.0-only. Beiträge von Dritten setzen eine Contributor License Agreement voraus (Dual-Licensing bleibt offen).
