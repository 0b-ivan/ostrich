<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/wordmark-light.svg">
  <img src="docs/img/wordmark-dark.svg" alt="Ostrich" width="240">
</picture>

**Kopf in den Sand, Werbung weg.**
Dein eigener DNS-Filter: DoH und DoT, ein Binary, null Fremdanbieter dazwischen.

[![CI](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml)
[![Image](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml)
[![Version](https://img.shields.io/github/v/release/0b-ivan/ostrich?label=Version)](https://github.com/0b-ivan/ostrich/releases/latest)
[![Lizenz: AGPL-3.0](https://img.shields.io/badge/Lizenz-AGPL--3.0%20%2B%20kommerziell-blue)](#lizenz)
[![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)](https://www.rust-lang.org)
[![Container](https://img.shields.io/badge/ghcr.io-0b--ivan%2Fostrich-2496ed?logo=docker&logoColor=white)](https://github.com/0b-ivan/ostrich/pkgs/container/ostrich)
[![Plattformen](https://img.shields.io/badge/amd64%20%C2%B7%20arm64-lightgrey)](docs/entwicklung.md)

**Deutsch** · [English](README.en.md)

</div>

![Ostrich: Log, Karte, Statistik](docs/img/log.png)

## Warum Ostrich

Ein DNS-Filter im Netz ist bequem, hat aber einen Haken: Der Anbieter sieht jede Domain, die du aufrufst, und das Gratis-Kontingent endet irgendwann. Ostrich dreht das um. Du betreibst den Filter selbst, du besitzt Log und Statistik, und du entscheidest, wer deine Anfragen am Ende noch sieht (nur der Upstream, den du wählst, Standard ist Quad9).

- **Schnell.** Antwort-Cache mit Serve-Stale, Prefetch und Vorwärmen. Cache-Treffer brauchen rund 1,4 ms, in der Messung schneller als NextDNS und Cloudflare ([Messwerte](docs/messwerte.md)).
- **Klein.** Ein statisches Rust-Binary, serverseitiges HTML, keine Datenbank. Als Image für amd64 und arm64.
- **Pro Gerät und pro Profil.** Jedes Gerät hat einen eigenen Schlüssel in der Adresse und gehört zu einem Profil mit eigenen Regeln, Listen, Diensten und Sicherer Suche. „Kinder“ blockt TikTok, „Standard“ nicht. Einen Zugang entziehst du mit einem Klick.
- **Für dich und deine Leute.** Weitere Nutzer bekommen ein eigenes Login und eigene Profile. Du siehst von ihnen nur Zähler, es sei denn, sie geben das Log frei. Kinderprofile ändert nur du.
- **Ehrlich.** Gedacht für einen Betreiber mit Familie und Freunden, nicht als Dienst für Fremde. Es gibt keinen Fallback auf einen anderen DNS-Server auf dem Gerät: Fällt Ostrich aus, merkst du es. Dafür gibt es `/healthz`, einen zweiten Upstream, einen zweiten Node und Metriken.

## Funktionen

| | |
|---|---|
| **Protokolle** | DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250, optional), klassisches DNS nur für erlaubte Netze |
| **Profile** | Regeln, Listen, Kategorien, Dienste, Sicherheit, Sichere Suche und Zeitpläne je Profil. Jedes Gerät gehört zu genau einem Profil, der Wechsel gilt sofort |
| **Vorlagen** | Beim Anlegen eines Profils: „Nur Werbung“, „Standard“, „Streng (Sicherheit)“, „Kind“, „Fokus (Arbeit)“ |
| **Überwachung** | Meldungen per ntfy (kostenlos, ohne Konto) und Webhook bei Upstream-Ausfall, ablaufendem Zertifikat, neuer Version, fehlgeschlagenem Listen-Update und auffälliger Anfragegrenze; Testknopf. Dazu ein Ende-zu-Ende-Check `/dns-query/_check` für Uptime Kuma mit fertigen Monitor-Angaben |
| **Sicherung** | Export und Import der Konfiguration (alles oder Teile: Profile, Regeln, Listen, Geräte, Nutzer, Einstellungen) für den Umzug auf einen anderen Server, mit Vorschau und automatischer Sicherung vor dem Import. Auch per API und `ostrich ctl` |
| **Nutzer** | eigenes Login (Passwort), eigene Profile und Geräte, Log-Freigabe je Nutzer, Kinderprofile nur vom Admin änderbar. zusätzlich Anmeldung per SSO (OIDC, z. B. Authentik) mit Rollen aus Gruppen (Client-Secret in der Oberfläche oder per `.env`), Passwort-Login danach abschaltbar |
| **Filter** | Blocklisten (Hosts, AdBlock, Domainlisten) mit Auto-Update, Allow- und Denylist, Block-Antwort einstellbar |
| **Kategorien** | Schalter für Werbung und Tracker, Erwachsenes, Glücksspiel (HaGeZi-Listen), je Kategorie ein Zeitplan möglich |
| **Dienste** | 18 Dienste sperren (TikTok, Instagram, YouTube, Netflix, Discord …), mit Zeitplänen („außer 18–20 Uhr“) |
| **Sicherheit** | Bedrohungsfeeds, neu registrierte Domains, DynDNS, Schadsoftware-Hoster, Missbrauchs-Endungen, Krypto-Mining, Tunnel-Dienste, IPFS-Gateways, Rebinding-Schutz |
| **Sichere Suche** | Google, Bing, DuckDuckGo und YouTube (moderat oder streng) per DNS erzwungen |
| **Schutz** | CNAME-Tarnung, HTTPS/SVCB-Ziele und DNS-Rebinding werden geprüft, Upstream-Antworten werden validiert |
| **Upstream** | Quad9, Cloudflare, NextDNS, eigener DoH-Server oder lokales Unbound (rekursiv, DNSSEC, liegt der Compose-Datei bei), mit Ausweichziel und Test vor dem Speichern |
| **Zweiter Node** | Ein Folge-Node holt Profile, Geräte und Regeln vom Haupt-Node und springt bei einem Ausfall ein |
| **Log** | RAM-Puffer live, dazu SQLite (`data/log.db`): durchsuchbar nach Domain, Gerät und Aktion über die ganze Aufbewahrungszeit mit „Ältere Anfragen“, Aufbewahrung einstellbar oder aus. Ein Block nennt seine Quelle (Liste, Kategorie, Dienst), und jede Zeile hat „Erlauben“ oder „Blocken“ auch am Handy |
| **Dienste im Log** | Das Log nennt zu vielen Domains Dienst, Firma und Zweck („Sentry · Fehlerberichte“): rund 140 eigene Beschriftungen plus Firmendaten aus AdGuards companiesdb (CC BY-SA 4.0, zur Laufzeit geladen). Optional ordnet eine KI (OpenRouter oder eigenes Ollama) unbekannte Domains ein, nur Domainnamen, mit Tageslimit, Token- und Kostenzähler (in US-Dollar), Monatsbudget gesamt und je Nutzer und Not-Aus. Schalter, Endpunkt, Modell und Schlüssel stellst du unter Einstellungen → KI ein. Sie sperrt nie |
| **Statistik** | Live-Kacheln (Anfragen pro Minute, aktive Geräte und Nutzer, Blockquote) mit 24-Stunden-Verlauf, Nutzer sehen nur ihre eigenen Geräte, der Admin zusätzlich alle; Anfragen, Block-Rate, Cache-Quote, Antwortzeiten (Median, p95) je Stunde, geschätzte eingesparte Datenmenge insgesamt, je Profil und je Gerät (Schätzung, keine Messung) |
| **Karte** | Live-Weltkarte der Anfragen nach Standort der Zielserver, abschaltbar |
| **Geräte** | eigener Schlüssel je Gerät, Tabelle mit Aktivität, Profil, Löschen und Neu anmelden, Anleitung für iOS, Android, Windows, Linux, Browser. Apple-Profile werden mit dem TLS-Zertifikat signiert („Verifiziert“ statt „Nicht signiert“) |
| **Sprache** | Oberfläche auf Deutsch und Englisch. Die Sprache folgt dem Browser (`Accept-Language`) und lässt sich im Kopf mit DE/EN umschalten, pro Nutzer gespeichert. Texte fest im Binary, Test und CI melden fehlende oder überzählige Übersetzungen |
| **Bedienung** | Web-Oberfläche (auch am Handy) mit Startseite und den Reitern Log, Statistik, Filter, Geräte, Nutzer-Menü für Einstellungen und Abmelden, REST-API, `ostrich ctl`, Prometheus-Metriken |
| **Meldungen** | Glocke im Kopf: neue Version (mit Update-Knopf), Empfehlung für den lokalen Resolver (Unbound), Block-Empfehlungen für Tracker, die deine Geräte durchlassen (für jeden Nutzer, nur eigene Profile, mit Erklärung, Liste statt Einzelsperren und 24 h Probesperre), Hinweise der Anomalie-Erkennung |
| **TLS** | eigenes Zertifikat oder Let's Encrypt (Wildcard per DNS-01 über Cloudflare) |

Nicht dabei, mit Absicht: DHCP, autoritativer DNS, Betrieb als Dienst für Fremde.

## Oberfläche

| Log | Profile |
|---|---|
| ![Log](docs/img/log.png) | ![Profile](docs/img/profile.png) |

| Regeln je Profil | Nutzer |
|---|---|
| ![Regeln](docs/img/regeln.png) | ![Nutzer](docs/img/nutzer.png) |

| Listen (Kategorien, Dienste, Zeitpläne einklappbar) | Statistik |
|---|---|
| ![Listen](docs/img/listen.png) | ![Statistik](docs/img/statistik.png) |

| Neues Profil aus Vorlage |
|---|
| ![Neues Profil](docs/img/profil-neu.png) |

| Karte | Geräte |
|---|---|
| ![Karte](docs/img/karte.png) | ![Geräte](docs/img/geraete.png) |

| Einstellungen | Sicherung (Export und Import) |
|---|---|
| ![Einstellungen](docs/img/einstellungen.png) | ![Sicherung](docs/img/sicherung.png) |

Am Handy:

<img src="docs/img/log-handy.png" width="180" alt="Log am Handy"> <img src="docs/img/listen-handy.png" width="180" alt="Listen am Handy"> <img src="docs/img/karte-handy.png" width="180" alt="Karte am Handy"> <img src="docs/img/geraete-handy.png" width="180" alt="Geräte am Handy"> <img src="docs/img/profile-handy.png" width="180" alt="Profile am Handy">

Die Bilder zeigen Demodaten, keine echten Schlüssel oder Adressen.

## Schnellstart

Du brauchst einen Server mit Docker, eine Domain bei Cloudflare (für das Wildcard-Zertifikat) und ein Cloudflare-API-Token mit Zone:Read und DNS:Edit.

**1. Konfiguration anlegen**

```sh
git clone https://github.com/0b-ivan/ostrich && cd ostrich/deploy
mkdir -p data
cp hetzner.example.toml data/ostrich.toml        # DOMAIN und DEINE@MAIL ersetzen
echo 'CLOUDFLARE_API_TOKEN=...' > .env
```

**2. Starten**

```sh
docker compose up -d
docker compose exec ostrich cat /data/erststart-passwort.txt   # erstes Passwort, nach dem Ändern gelöscht
```

`dns.example.com` und `*.dns.example.com` zeigen als A-Eintrag auf den Server, ohne Cloudflare-Proxy. Teste zuerst mit `acme_directory = "staging"`.

**3. Gerät anmelden**

Admin-Oberfläche auf `http://127.0.0.1:8080` (SSH-Tunnel) öffnen, unter „Geräte“ ein Gerät anlegen und der Anleitung für das Betriebssystem folgen. Auf dem iPhone reicht ein QR-Code.

**4. Profile und Nutzer (optional)**

Unter „Filter“ › „Profile“ legst du weitere Profile an (zum Beispiel „Kinder“ als Kopie von „Standard“) und ordnest Geräte unter „Geräte“ zu. Unter „Einstellungen“ › „Nutzer“ legst du Familie oder Freunde mit eigenem Login an. Mehr in [Konfiguration](docs/konfiguration.md#mehrere-nutzer).

**Aktualisieren**

```sh
./update.sh X.Y.Z     # im Ordner deploy/: Image holen, Datenbank online sichern, tauschen (Lücke nur der Neustart), bei Fehler zurück
```

Oder per Knopf: Glocke › Meldungen › „Auf X.Y.Z aktualisieren“. Ein kleiner Updater-Container (einziger mit Docker-Socket) sichert `data/`, tauscht das Image und rollt zurück, wenn die neue Version nicht gesund wird. Mehr in [Betrieb](docs/betrieb.md#update-knopf).

Fertige Binaries für amd64 und arm64 und das Changelog stehen unter [Releases](https://github.com/0b-ivan/ostrich/releases).

Hinter einem bestehenden Reverse-Proxy oder ohne Docker: [Betrieb](docs/betrieb.md) und [Entwicklung](docs/entwicklung.md).

## Sprache der Oberfläche

Die Oberfläche gibt es auf Deutsch und Englisch. Ostrich nimmt die gespeicherte Wahl des Nutzers, sonst das Cookie `ostrich_lang`, sonst `Accept-Language` des Browsers (fehlt er, gilt Deutsch; nennt er nur andere Sprachen, Englisch). Der Umschalter DE/EN sitzt im Kopf neben dem Nutzer-Menü, auf der Anmeldeseite in der Fußzeile. Die Wahl wird beim Konto gespeichert und gilt auf jedem Gerät. Deutsch bleiben: Meldungen der REST-API, die Hilfe von `ostrich ctl`, Konsolen-Logs, Fehlertexte des Anmeldeservers und selbst vergebene Namen. Englische Doku: [README.en.md](README.en.md) und [docs/en/](docs/en/). Wie man übersetzt: [Entwicklung](docs/entwicklung.md#die-oberfläche-übersetzen).

## Messwerte in Kürze

Cache-Treffer über DoH, Median, vom Server aus gemessen:

| Ostrich | NextDNS | Cloudflare | Quad9 |
|---|---|---|---|
| 1,4 ms | 3,2 ms | 7,0 ms | 21,8 ms |

Bei Cache-Fehlschlägen bestimmt der Upstream die Zeit (Quad9 filtert Schadseiten, ist aber der langsamste). Methode, Grenzen und Ressourcenverbrauch: [Messwerte](docs/messwerte.md).

## Dokumentation

- [Konfiguration](docs/konfiguration.md): alle Optionen
- [Betrieb](docs/betrieb.md): Ports, Reverse-Proxy, Sicherheit, Updates, Fehlersuche
- [REST-API, CLI, Monitoring](docs/api.md): alle Aufrufe und Befehle
- [Changelog](CHANGELOG.md) und [Roadmap](docs/roadmap.md)
- [Architektur](docs/architektur.md): Ablauf einer Anfrage, Filter, Cache, Log, Karte
- [Messwerte](docs/messwerte.md)
- [Entwicklung](docs/entwicklung.md): Bauen, Tests, CI und Release
- Englisch: [README](README.en.md), [Configuration](docs/en/configuration.md), [Operations](docs/en/operations.md), [Architecture](docs/en/architecture.md), [Development](docs/en/development.md)

## Lizenz

Ostrich ist doppelt lizenziert:

- **Open Source:** [AGPL-3.0-only](LICENSE). Du darfst Ostrich frei nutzen, ändern und weitergeben. Bietest du eine geänderte Version Dritten über ein Netzwerk an, musst du deren Quelltext unter derselben Lizenz bereitstellen.
- **Kommerziell:** Brauchst du Ostrich ohne die AGPL-Pflichten, etwa in einem geschlossenen Produkt oder als Dienst, ohne den Quelltext offenzulegen, gibt es eine kommerzielle Lizenz auf Anfrage: [info@obivan.org](mailto:info@obivan.org).

Die Oberfläche bettet die Schrift JetBrains Mono ein (SIL Open Font License 1.1, [Lizenztext](assets/jetbrains-mono-OFL.txt)). Sie wird nicht von einem CDN geladen.

Beiträge von Dritten brauchen die [Contributor License Agreement (CLA)](CLA.md). Sie räumt dem Maintainer die Rechte ein, die für das Dual-Licensing nötig sind. Mehr unter [Mitmachen](CONTRIBUTING.md).
