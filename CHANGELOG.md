# Änderungsprotokoll

Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionen nach [SemVer](https://semver.org/lang/de/).
Vor 1.0 können sich Konfiguration und Schnittstellen noch ändern.

## [Unveröffentlicht]

## [0.1.0] – 2026-12-19

Erster Stand, der in Betrieb ist (Hetzner, DoH und DoT).

### Phase 0: DNS-Grundlagen
- DoH-Server (RFC 8484) mit Blocklisten und Gerätepfad, DoT, Port 53 mit Zugriffsliste.
- Antwort-Cache mit Serve-Stale, Prefetch und Vorwärmen; Sicherung auf Platte.
- Antwortprüfung: CNAME-Ketten, HTTPS/SVCB, DNS-Rebinding-Schutz.
- Wildcard-Zertifikat per ACME (DNS-01), Docker-Image, Compose-Datei.

### Phase 1: Betrieb
- Verwaltungsoberfläche: Anmeldung mit Sperre nach Fehlversuchen, Log, Regeln, Listen, Einstellungen.
- Query-Log (RAM und Tagesdateien, einstellbare Aufbewahrung), Live-Log.
- Statistik-Dashboard mit Antwortzeiten, Weltkarte mit Live-Anfragen.
- Upstream wählbar, Ausfall-Upstream (Cloudflare Security), `/healthz`, `/metrics`.
- REST-API unter `/api/v1/` und CLI `ostrich ctl`.
- Gerät einrichten für iOS/macOS, Android, Windows, Linux und Browser; eigener Schlüssel pro Gerät, Geräte-Tabelle, Altzugang abschaltbar.
- Image bei jedem Push nach ghcr.io: `main` = Prod, `staging` = Test.

### Phase 2: Komfort
- Kategorien: Werbung, Malware, Erwachsene, Glücksspiel u. a. (HaGeZi, Block List Project).
- 18 Dienste sperren, Zeitpläne für Dienste und Kategorien.
- Sichere Suche für Google, Bing, DuckDuckGo und YouTube.
- Reiter Sicherheit: neu registrierte Domains, DynDNS, Hoster, Missbrauchs-Endungen, Krypto-Mining, Tunnel, IPFS, Rebinding-Schalter.
- Mobile Ansicht mit einzeiliger Menüleiste.

### Geändert
- DoH-Adresse ohne internen Port hinter einem Reverse-Proxy (`public_port`).
- Pi Zero (ARMv6) ist keine Zielplattform mehr; die Karte ist immer enthalten.
- Docker-Build mit eigenem Abhängigkeits-Layer und Cache.

### Hinzugefügt
- Einstellungen, Bereich „Daten“: Statistik zurücksetzen und alle Daten löschen (mit Bestätigung).
- Version und Commit in der Fußzeile, in den Einstellungen, in `/api/v1/status` und per `ostrich --version`.

### Behoben
- Dashboard stürzte bei leerer Statistik ab.

[Unveröffentlicht]: https://github.com/0b-ivan/ostrich/compare/main...staging
[0.1.0]: https://github.com/0b-ivan/ostrich/commits/main
