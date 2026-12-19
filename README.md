<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/wordmark-light.svg">
  <img src="docs/img/wordmark-dark.svg" alt="Ostrich" width="240">
</picture>

**Kopf in den Sand, Werbung weg.**
Dein eigener DNS-Filter: DoH und DoT, ein Binary, null Fremdanbieter dazwischen.

[![CI](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml/badge.svg)](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml)
[![Image](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml/badge.svg)](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml)
[![Lizenz: AGPL-3.0](https://img.shields.io/badge/Lizenz-AGPL--3.0-blue)](#lizenz)
[![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust)](https://www.rust-lang.org)
[![Container](https://img.shields.io/badge/ghcr.io-0b--ivan%2Fostrich-2496ed?logo=docker&logoColor=white)](https://github.com/0b-ivan/ostrich/pkgs/container/ostrich)
[![Plattformen](https://img.shields.io/badge/amd64%20%C2%B7%20arm64%20%C2%B7%20armv6-lightgrey)](docs/entwicklung.md)

</div>

![Ostrich: Log, Karte, Statistik](docs/img/log.png)

## Warum Ostrich

Ein DNS-Filter im Netz ist bequem, hat aber einen Haken: Der Anbieter sieht jede Domain, die du aufrufst, und das Gratis-Kontingent endet irgendwann. Ostrich dreht das um. Du betreibst den Filter selbst, du besitzt Log und Statistik, und du entscheidest, wer deine Anfragen am Ende noch sieht (nur der Upstream, den du wählst, Standard ist Quad9).

- **Schnell.** Antwort-Cache mit Serve-Stale, Prefetch und Vorwärmen. Cache-Treffer brauchen rund 1,4 ms, in der Messung schneller als NextDNS und Cloudflare ([Messwerte](docs/messwerte.md)).
- **Klein.** Ein statisches Rust-Binary, serverseitiges HTML, keine Datenbank. Läuft auf einem großen Server und, ohne Karte gebaut, auf einem Raspberry Pi Zero.
- **Pro Gerät erkennbar.** Jedes Gerät hat seinen eigenen Schlüssel in der Adresse. Log, Statistik und Tabelle trennen nach Gerät, einen Zugang entziehst du mit einem Klick.
- **Ehrlich.** Gedacht für einen Betreiber mit eigenen Geräten, nicht als Dienst für Fremde. Es gibt keinen Fallback auf einen anderen DNS-Server auf dem Gerät: Fällt Ostrich aus, merkst du es. Dafür gibt es `/healthz`, einen zweiten Upstream und Metriken.

## Funktionen

| | |
|---|---|
| **Protokolle** | DoH (RFC 8484), DoT (RFC 7858), klassisches DNS nur für erlaubte Netze |
| **Filter** | Blocklisten (Hosts, AdBlock, Domainlisten) mit Auto-Update, Allow- und Denylist, Block-Antwort einstellbar |
| **Kategorien** | Schalter für Werbung und Tracker, Erwachsenes, Glücksspiel (HaGeZi-Listen), je Kategorie ein Zeitplan möglich |
| **Dienste** | 18 Dienste sperren (TikTok, Instagram, YouTube, Netflix, Discord …), mit Zeitplänen („außer 18–20 Uhr“) |
| **Sicherheit** | Bedrohungsfeeds, neu registrierte Domains, DynDNS, Schadsoftware-Hoster, Missbrauchs-Endungen, Krypto-Mining, Tunnel-Dienste, IPFS-Gateways, Rebinding-Schutz |
| **Sichere Suche** | Google, Bing, DuckDuckGo und YouTube (moderat oder streng) per DNS erzwungen |
| **Schutz** | CNAME-Tarnung, HTTPS/SVCB-Ziele und DNS-Rebinding werden geprüft |
| **Upstream** | Quad9, Cloudflare, NextDNS oder eigener DoH-Server, mit Ausweichziel und Test vor dem Speichern |
| **Log** | RAM-Puffer plus Tagesdatei, live, filterbar, Aufbewahrung einstellbar oder aus |
| **Statistik** | Anfragen, Block-Rate, Cache-Quote, Antwortzeiten (Median, p95) je Stunde |
| **Karte** | Live-Weltkarte der Anfragen nach Standort der Zielserver, abschaltbar |
| **Geräte** | eigener Schlüssel je Gerät, Tabelle mit Aktivität, Löschen und Neu anmelden, Anleitung für iOS, Android, Windows, Linux, Browser |
| **Bedienung** | Web-Oberfläche (auch am Handy), REST-API, `ostrich ctl`, Prometheus-Metriken |
| **TLS** | eigenes Zertifikat oder Let's Encrypt (Wildcard per DNS-01 über Cloudflare) |

Nicht dabei, mit Absicht: DHCP, autoritativer DNS, Mandanten.

## Oberfläche

| Karte | Statistik |
|---|---|
| ![Karte](docs/img/karte.png) | ![Statistik](docs/img/statistik.png) |

| Geräte | Einstellungen |
|---|---|
| ![Geräte](docs/img/geraete.png) | ![Einstellungen](docs/img/einstellungen.png) |

Am Handy:

<img src="docs/img/log-handy.png" width="220" alt="Log am Handy"> <img src="docs/img/karte-handy.png" width="220" alt="Karte am Handy"> <img src="docs/img/geraete-handy.png" width="220" alt="Geräte am Handy">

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
docker compose logs ostrich | grep ADMIN-LOGIN   # Passwort, nur beim ersten Start
```

`dns.example.com` und `*.dns.example.com` zeigen als A-Eintrag auf den Server, ohne Cloudflare-Proxy. Teste zuerst mit `acme_directory = "staging"`.

**3. Gerät anmelden**

Admin-Oberfläche auf `http://127.0.0.1:8080` (SSH-Tunnel) öffnen, unter „Geräte“ ein Gerät anlegen und der Anleitung für das Betriebssystem folgen. Auf dem iPhone reicht ein QR-Code.

Hinter einem bestehenden Reverse-Proxy, ohne Docker oder auf dem Pi Zero: [Betrieb](docs/betrieb.md) und [Entwicklung](docs/entwicklung.md).

## Messwerte in Kürze

Cache-Treffer über DoH, Median, vom Server aus gemessen:

| Ostrich | NextDNS | Cloudflare | Quad9 |
|---|---|---|---|
| 1,4 ms | 3,2 ms | 7,0 ms | 21,8 ms |

Bei Cache-Fehlschlägen bestimmt der Upstream die Zeit (Quad9 filtert Schadseiten, ist aber der langsamste). Methode, Grenzen und Ressourcenverbrauch: [Messwerte](docs/messwerte.md). Der Lauf auf echter Pi-Zero-Hardware ist noch nicht gemessen.

## Dokumentation

- [Konfiguration](docs/konfiguration.md): alle Optionen
- [Betrieb](docs/betrieb.md): Ports, Reverse-Proxy, Sicherheit, Updates, Fehlersuche
- [REST-API, CLI, Monitoring](docs/api.md)
- [Architektur](docs/architektur.md): Ablauf einer Anfrage, Filter, Cache, Log, Karte
- [Messwerte](docs/messwerte.md)
- [Entwicklung](docs/entwicklung.md): Bauen, ARMv6, CI und Release

## Lizenz

AGPL-3.0-only. Beiträge von Dritten setzen eine Contributor License Agreement voraus (Dual-Licensing bleibt offen).
