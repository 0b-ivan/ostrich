# Ostrich

Kopf in den Sand, Werbung weg. Selbst gehosteter DNS-Filter (DoH).

**Stand: Phase 0 (Spike).** DoH (GET + POST, HTTP/1.1 + h2), eine oder mehrere Blocklisten (Hosts, AdBlock `||domain^`, Domainliste), Allow/Deny, Gerät über den URL-Pfad (`/dns-query/<schlüssel>/<gerät>`), Upstream DoH (Quad9). Geblockt = NXDOMAIN. Query-Log (RAM-Ringpuffer plus Tagesdatei `data/log/log-JJJJ-MM-TT.ndjson.gz`, Retention, Zähler; `log_mode`, `log_retention_days` in der Config). Admin-Oberfläche (serverseitiges HTML, ohne JavaScript): Log, Regeln, Listen, Geräte. DoT (Port 853, Hostname `<gerät>--<schlüssel>.<dot_domain>`, derselbe Schlüssel wie bei DoH, braucht ein Wildcard-Zertifikat). Antwort-Cache (nach dem Filter, TTL-bewusst). Klassisches DNS auf Port 53 nur für erlaubte Netze (`dns_listen`, `dns_allow`). TLS wahlweise mit eigenen Dateien oder automatisch per Let's Encrypt mit Cloudflare DNS-01 (`acme_domain`, Wildcard), Erneuerung und Neuladen ohne Neustart.

## Oberfläche (Mockup)

> **Die Bilder zeigen ein Mockup mit Demo-Daten**, nicht die echte Oberfläche. Gebaut sind inzwischen alle sieben Seiten (Log, Karte, Regeln, Listen, Geräte, Statistik, Einstellungen). Die Bilder zeigen noch das Mockup.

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

## Karte, Statistik, Einstellungen

- **Zeitzone:** `timezone` in der Config (`Europe/Berlin` oder ein POSIX-String wie `CET-1CEST,M3.5.0,M10.5.0/3`, der keine tzdata braucht). Gilt für Uhrzeiten im Log und für die Tage der Statistik. Gespeichert wird intern UTC, die Log-Dateien heißen nach UTC-Tagen. Ohne Angabe gilt die Umgebungsvariable `TZ`, sonst UTC. Das Docker-Image bringt tzdata mit. Beim Umstellen der Zeitzone verschieben sich nur künftige Statistik-Tage.
- **Statistik:** Zähler und Top-Domains je Tag (in der Zeitzone), alle 5 Minuten in `data/stats.json` gesichert, 30 Tage lang.
- **Einstellungen:** Antwort bei geblockter Domain (NXDOMAIN, 0.0.0.0, REFUSED), Log (Umfang und Dauer), Karte an/aus, DoH-Schlüssel rotieren, Passwort. Diese Werte liegen in `data/state.toml` und übersteuern die Config.
- **Karte (Feature `map`):** Vektor- und Punktkarte (Natural Earth, Public Domain), serverseitig als SVG gezeichnet. Der Ostrich-Server ist der Mittelpunkt, Bögen laufen von den Geräten zum Server und vom Server zu den Zielservern. Aktive Verbindungen (letzte 5 Minuten) sind weiß, ältere gestrichelt und blasser. Zoom per Links (ohne JavaScript) oder per Mausrad, Pinch und Ziehen (kleines Skript `/static/map.js`). Geräte und Zielorte sind anklickbar und zeigen ihre Statistik. Standorte kommen aus DB-IP Lite City (CC BY 4.0, https://db-ip.com), monatlich geladen nach `data/geo/` (etwa 130 MB Download, geschätzt 100 bis 200 MB RAM, nicht gemessen). Der Server-Standort wird aus der IP von `public_host` bestimmt (kein Dienst von Dritten) und lässt sich mit `server_lat`, `server_lon`, `server_name` überschreiben. Geräte-Standorte kommen aus der Client-IP und nur bei eingeschaltetem Log, die IP wird nie gespeichert. Mobilfunk-Standorte sind oft grob. Ist die Karte aus, fehlt der Reiter und `/map` liefert 404. „Live“ lädt die Seite alle 5 s neu. Der Pi-Zero-Build (`deploy/build.sh armv6`) enthält die Karte nicht. Ein Build ohne Karte: `cargo build --release --no-default-features`.

## Cache und Antwortprüfung

- **Cache:** Schlüssel ist Name, Typ, Klasse und DO-Bit. Der Filter läuft davor, Geblocktes landet nie im Cache. TTL mindestens 20 s, höchstens 6 Std.; NXDOMAIN und leere Antworten höchstens 60 s. Bei Treffern laufen die TTLs herunter.
- **Serve-Stale (RFC 8767):** Abgelaufene Einträge werden bis `serve_stale_hours` (Standard 24, 0 = aus) nach Ablauf sofort mit TTL 30 s geliefert und im Hintergrund erneuert, pro Eintrag höchstens eine Erneuerung gleichzeitig.
- **Prefetch:** Wird ein Eintrag im letzten Zehntel seiner Lebenszeit gefragt und wurde er in dieser Lebenszeit schon mindestens zweimal abgefragt, wird er im Hintergrund erneuert. Höchstens `prefetch_max` (Standard 4, 0 = aus) gleichzeitig. Veraltete Einträge werden bei Platzmangel zuerst verdrängt, dann der am längsten unbenutzte.
- **Antwortprüfung** (auch bei Cache-Treffern, vor dem Speichern): Jeder Name einer CNAME-Kette, das Ziel eines HTTPS/SVCB-Alias und der TargetName im Dienstmodus laufen durch Allow/Deny/Listen („CNAME-Tarnung“, „https-ziel“). `ipv4hint` und `ipv6hint` sowie A/AAAA mit privaten, Loopback- oder Link-Local-Adressen für öffentliche Namen werden verworfen („rebinding“, abschaltbar mit `rebinding_protection = false`). Ausnahmen: Namen auf Allow und die Zonen in `local_zones` (Standard: local, lan, home.arpa, internal, localdomain, fritz.box) sowie Namen ohne Punkt. ECH-Schlüssel bleiben unberührt. Eine verworfene Antwort wird wie ein Block beantwortet (bei `0.0.0.0` bekommen HTTPS/SVCB eine leere Antwort) und im Log mit Grund geführt.
- Die Statistik zählt veraltet gelieferte und vorab erneuerte Antworten.

## Upstream, Monitoring, REST-API

- **Upstream:** Einstellungen → „Upstream“: Voreinstellung (Quad9, Cloudflare Security, Cloudflare, NextDNS) oder eigene https-DoH-Adresse, dazu ein Ausweichziel. Vor dem Speichern geht eine Testanfrage an jede Adresse; gilt sofort ohne Neustart. Ein dort gespeicherter Wert übersteuert `upstream` und `upstream_fallback` aus der Config. Fällt der erste aus, wird er 30 s übersprungen (Timeout mit Ausweichziel 2 s).
- **Monitoring:** `/healthz` (DoH-Port) liefert 503, wenn kein Upstream erreichbar ist. `/metrics` (Admin-Port, Prometheus) nur mit `metrics_token` und `Authorization: Bearer`.
- **REST-API:** `/api/v1/` auf dem Admin-Port, nur mit `api_token` (mindestens 32 Zeichen) als Bearer. `GET status|rules|lists|log?limit=|stats?days=`, `POST rules` (`{"kind":"allow|deny","pattern":"x.com"}`), `DELETE rules?pattern=`, `POST lists` (`{"name","url"}`), `DELETE lists?url=`, `POST lists/toggle` (`{"url"}`), `POST lists/reload`. Ohne gültiges Token antwortet der Pfad mit 404.

- **CLI:** `ostrich ctl <befehl>` spricht die REST-API an (`status`, `stats [tage]`, `log [n]`, `rules`, `allow|deny <domain>`, `unrule <domain>`, `lists`, `list-add <name> <url>`, `list-del <url>`, `list-toggle <url>`, `list-reload`, `--json` für die rohe Antwort). Umgebung: `OSTRICH_TOKEN` (= `api_token`), `OSTRICH_URL` (Standard `http://127.0.0.1:8080`). Im Container: `docker compose exec ostrich ostrich ctl rules` mit gesetztem Token.
- **Fehlerzähler:** „Upstream-Fehler“ zählt nur Anfragen, die wirklich scheiterten. Fehler beim Vorwärmen und Prefetch stehen getrennt als „Fehler im Hintergrund“.

## Starten

```sh
cp deploy/ostrich.example.toml deploy/data/ostrich.toml   # anpassen, Zertifikat nach deploy/data legen
docker compose -f deploy/docker-compose.yml up --build
```

Lokal ohne Docker: `cargo run -- ostrich.toml`. Ohne `tls_cert` läuft Klartext-HTTP (Test).

Handy: DoH-URL `https://dns.example.com:8443/dns-query/<schlüssel>/mein-handy`. Den Schlüssel (8 Zeichen) zeigt Ostrich beim Start im Log und unter „Einstellungen“; dort lässt er sich rotieren (der alte gilt 7 Tage weiter). Browser-DoH (Firefox/Chrome) funktioniert mit derselben URL. Android „Privater DNS“: Hostname `mein-handy--<schlüssel>.dns.example.com` (DoT, `dot_listen = "0.0.0.0:853"` und `dot_domain` setzen).

Test: `curl --http2 -H 'content-type: application/dns-message' --data-binary @query.bin https://…/dns-query/<schlüssel>/x`

Statische Binaries: `pip install cargo-zigbuild ziglang`, dann `deploy/build.sh amd64|arm64|armv6` (Zig ersetzt die C-Toolchain, nichts weiter nötig). armv6 ist der Pi Zero.

Lizenz: AGPL-3.0.

## CI und Release

- Bei jedem PR: `cargo fmt --check`, Clippy, Tests, dazu ARMv6-Build mit Rauchtest unter QEMU (`.github/workflows/ci.yml`).
- Bei einem Tag `v*`: Binaries für amd64, arm64 und armv6, Multi-Arch-Image `ghcr.io/0b-ivan/ostrich` und GitHub-Release mit Changelog aus den Commits (`.github/workflows/release.yml`). Ein Tag wird nie automatisch gesetzt.
