# Architektur

Ostrich ist ein einzelner Prozess (Rust, tokio). Er enthält Resolver, Filter, Cache, Log, Statistik und Admin-Oberfläche. Es gibt keine Datenbank: Zustand liegt in TOML und JSON-Dateien unter `data/`.

```
Gerät ── DoH (HTTPS) ──┐
Gerät ── DoQ (853/udp)
Gerät ── DoT (853) ────┼─► Gerät/Schlüssel erkennen ─► Resolver ─► Filter ─► Cache ─► Upstream (DoH)
LAN ─── DNS (53) ──────┘                                  │           │        │
                                                          ▼           ▼        ▼
                                                   Log + Statistik  Block-Antwort  Antwortprüfung
```

## Ablauf einer Anfrage

Der Resolver (`src/resolver.rs`) kennt kein HTTP. Er bekommt Bytes und gibt Bytes zurück.

1. **Gerät erkennen** (`src/ident.rs`, `src/net.rs`). Bei DoH steht der Schlüssel unter `/dns-query/<schlüssel>`, bei DoT und DoQ (`src/doq.rs`) im Servernamen `<schlüssel>.<dot_domain>`. Für den gemeinsamen Zugang gibt es zusätzlich `/<gerät>` am Ende des Pfads oder `<gerät>--` vor dem Schlüssel im Servernamen. Ein falscher oder fehlender Schlüssel ergibt bei DoH 404. Port 53 kennt keine Geräte und lässt nur erlaubte Netze zu (`dns_allow`).
2. **Profil** (`src/profiles.rs`). Jedes Gerät gehört zu genau einem Profil. Das Profil liefert Filter, Sichere Suche und die Einstellungen der Antwortprüfung. Ein unbekanntes Gerät oder der Altzugang bekommt „Standard“ (beim Altzugang ist der Name aus der Adresse nur ein Etikett mit `~`). Die Profile werden bei jeder Änderung neu übersetzt und atomar getauscht.
3. **Filter** (`src/filter.rs`) prüft den Namen und alle Elternnamen in der Reihenfolge Allow und Kategorieausnahmen, Deny, Blocklisten und aktive Zeitfenster. Ein Block liefert je nach Einstellung NXDOMAIN, eine Nulladresse oder REFUSED. Die Anfrage erreicht den Cache nicht. Jede Blockmenge trägt einen Anzeigenamen (`Timed.label`), der im Log als Blockquelle steht.
4. **Sichere Suche** (`src/safesearch.rs`). Für ausgewählte Suchmaschinen liefert Ostrich bei A und AAAA einen CNAME samt Antworten für das Ziel. HTTPS-Anfragen erhalten eine leere Antwort. Dieser Zweig greift separat auf Cache und Upstream zu und überspringt die reguläre Antwortprüfung.
5. **Cache** (`src/cache.rs`). Der Schlüssel besteht aus Name, Typ, Klasse und DO-Bit. Bei einem Treffer muss die Anfrage nicht auf den Upstream warten.
6. **Upstream** (`src/upstream.rs`). Ostrich baut die Anfrage neu: Frage, ID, RD und DO-Bit des Clients, sonst nichts (keine EDNS-Optionen wie Client-Subnetz, Cookie oder Padding). Dann fragt Ostrich die DoH-Ziele per POST in der konfigurierten Reihenfolge ab. Nach einem Fehler rückt das Ziel für 30 Sekunden ans Ende. Sobald ein Ziel antwortet, endet die Suche.
7. **Antwortprüfung** (`src/inspect.rs`). Bei regulären Antworten aus dem Cache oder vom Upstream prüft Ostrich CNAME- und HTTPS/SVCB-Ziele sowie private Adressen einschließlich `ipv4hint` und `ipv6hint`. Bei einer Allow-Regel oder einer Kategorieausnahme für den angefragten Namen entfällt diese Prüfung. Lokale Zonen dürfen private Adressen liefern.
8. **Log und Statistik**. Das Log folgt dem eingestellten Umfang. Die Statistik zählt unabhängig davon. Die Karte bekommt bei aktiver Standortsuche Ziel und Gerät.

Eine neue Filterregel wirkt sofort, auch für schon gecachte Namen.

## Filter und Listen

- Eigene Listen und Kategorien ohne Zeitplan teilen eine Menge (`DomainSet`, sortierte 64-Bit-Hashes). Kategorien mit Zeitplan haben je eine eigene Menge. Dienste kommen aus dem eingebauten Katalog. Zeitfenster richten sich nach Ortszeit und können über Mitternacht gehen.
- Formate je Zeile sind Hosts, reine Domain oder AdBlock. Eine reine Domainliste darf auch einzelne Endungen enthalten. Bei `||domain^` endet der Name am Zirkumflex. Danach stehende Optionen wertet Ostrich nicht aus. Pfade und Optionen direkt nach dem Namen ohne Zirkumflex überspringt der Parser.
- Ein Update baut die Mengen neu und tauscht den Filter atomar (`arc-swap`). Das Lesen des Filters braucht keine Sperre. Regeländerungen verwenden die vorhandenen Listenmengen weiter.
- Schlägt ein Listen-Download fehl, bleibt der Fehler in der Listenansicht sichtbar (`error` in der API).

## Profile, Nutzer, zweiter Node

- **Vorlagen und Sicherung** (`src/templates.rs`, `src/backup.rs`, `src/backupui.rs`): Vorlagen bauen ein Profil aus vorhandenen Bausteinen. Der Export schreibt Teile des Stands als JSON. Der Import prüft die Datei und rechnet erst einen neuen Stand aus (`backup::plan`), sichert den alten nach `data/backup/` und übernimmt ihn dann (`backup::apply`, danach `sync::refresh_live`).
- **Profile** (`src/state.rs`, `src/profiles.rs`): Regeln, Listen, Kategorien, Dienste, Sichere Suche, Rebinding und Zeitfenster gelten je Profil. Zeitpläne sind global und werden nur über ihre Kennung genutzt. Die Blocklisten liegen nur einmal im Speicher (`App.sets`, je Quell-URL ein `DomainSet`), auch wenn mehrere Profile sie nutzen. Alte `state.toml`-Dateien werden beim Start in die Datenbank übernommen und zum Profil „Standard“ (`State::migrate`).
- **Nutzer** (`src/users.rs`): Ein Profil kann einem Nutzer gehören. Mitglieder sehen und ändern nur ihre Profile und Geräte. Die Prüfung sitzt zentral vor dem Routing (`users::check`), die Ansichten filtern über `State::scoped`. Die Admin-Oberfläche kennt den Anfragenden über eine Task-Variable (`admin::who`). Kinderprofile ändert nur der Admin, und er sieht deren Log immer. Von allen anderen sieht er nur Einträge, die der Nutzer freigibt (`State::admin_sees_device`).
- **Zweiter Node** (`src/sync.rs`): Ein Folge-Node holt `GET /api/v1/sync` vom Haupt-Node und ersetzt seinen geteilten Stand (alles außer Admin-Passwort, Statistik, Log, Cache).

## Eingesparte Daten (Schätzung)

DNS sieht keine Datenmengen, deshalb ist die Zahl eine **Schätzung** und in der Oberfläche so gekennzeichnet (`src/savings.rs`). Gezählt wird jede Anfrage, die eine Werbe- oder Tracker-Menge blockiert hat (eigene Listen und die Kategorie „Werbung und Tracker“, `filter::Kind::Werbung`), je Gerät und je Profil (`stats::note_ads`). Mal eine feste Annahme je Anfrage: 3 KiB (untere Grenze), 20 KiB (Mitte), 60 KiB (obere Grenze). Die Werte sind **nicht gemessen**, sondern eine Größenordnung: ein Zählpixel ist winzig, ein Werbebanner mit Bild einige zehn KiB, Video-Werbung deutlich mehr. Zur Einordnung der Gesamtgröße von Webseiten: [Web Almanac, Page Weight](https://almanac.httparchive.org/en/2024/page-weight). Dienste, Erwachsenes, Glücksspiel und Sicherheit zählen nicht mit, weil sie nicht gezielt Daten sparen. Die Zahlen je Profil gelten für das Profil zur Zeit der Anfrage. Wer genauere Werte will, ändert `savings::PER_BLOCK`.

Geblockte Domains vorab einmal zu laden, um die Größe zu messen, taugt nicht: Eine Domain ist keine URL, Tracker antworten oft nur auf konkrete Aufrufe, und der Server würde fremde Seiten abrufen.

## Cache

- TTL mindestens 20 s, höchstens 6 Std. NXDOMAIN und leere Antworten höchstens 60 s. Die TTLs in Antworten zählen herunter.
- **Serve-Stale** (RFC 8767): Abgelaufene Einträge werden bis `serve_stale_hours` nach Ablauf sofort mit TTL 30 s geliefert und im Hintergrund erneuert, pro Eintrag höchstens eine Erneuerung gleichzeitig.
- **Prefetch**: Wird ein Eintrag im letzten Zehntel seiner Lebenszeit gefragt und wurde er schon mindestens zweimal abgefragt, wird er im Hintergrund erneuert. Höchstens `prefetch_max` gleichzeitig.
- **Vorwärmen** (`preheat_top`): Nach dem Start löst Ostrich die meistgefragten Domains der letzten 7 Tage (aus der eigenen Statistik) vorab auf (A, AAAA, HTTPS), gedrosselt auf 4 gleichzeitige Anfragen und eine neue alle 25 ms. Es wird nichts geloggt oder als Anfrage gezählt.
- **Sicherung**: Der Cache wird alle 10 Minuten und beim Beenden als `data/cache.json` gespeichert und beim Start geladen. Danach liegt die Trefferquote sofort hoch.
- Verdrängt wird zuerst, was abgelaufen ist, dann der am längsten unbenutzte Eintrag.
- Fehler bei Prefetch und Vorwärmen werden getrennt von Upstream-Fehlern gezählt („Fehler im Hintergrund“), weil keine Anfrage daran gescheitert ist.

## Log und Statistik

- **Query-Log** (`src/querylog.rs`): RAM-Ringpuffer (`log_ring`) für die Oberfläche, dazu die SQLite-Datenbank `log.db` (`src/logdb.rs`, Tabelle `log` mit Indizes auf Zeit, Gerät und Aktion), alle 10 Sekunden gebündelt in einer Transaktion geschrieben, nie im DNS-Pfad. Die Log-Seite durchsucht mit Filter die Datenbank, begrenzt auf die Geräte, die der Anfragende sehen darf (Admin: alle außer Geräten von Nutzern, die ihr Log nicht teilen; Nutzer: eigene Geräte). Aufbewahrung `log_retention_days`, täglich bereinigt. Der Speicher steckt hinter dem Trait `LogStore`. Umfang: aus, nur Geblocktes, alles. Die Client-Adresse wird nie gespeichert.
- **Statistik** (`src/stats.rs`): Zähler und Top-Listen je Tag in der konfigurierten Zeitzone, 30 Tage, alle 5 Minuten als `data/stats.json` gesichert. Je Stunde zusätzlich Anfragen, Blocks, Fehler und **Antwortzeit-Eimer** (14 Bereiche von unter 0,1 ms bis über 1 s, getrennt nach Cache und Upstream). Einzelne Anfragen werden nicht gespeichert, deshalb bleibt die Datei klein. Median und p95 sind Schätzwerte aus den Eimern (Mitte des Bereichs).
- Zeiten werden in UTC gespeichert, Datum und Stunde der Anzeige richten sich nach `timezone`.

## Admin-Oberfläche, API

- Serverseitig erzeugtes HTML (`src/views.rs`, `src/admin.rs`). Die Adressen der Admin-Oberfläche liegen nach Themen getrennt in `src/admin/` (Grundseiten, Geräte, Anmeldung per SSO, Meldungen, Einstellungen, KI, Filter, Profile, Konten). Anmeldung, Origin-Prüfung und die Rechteprüfung für Mitglieder (`users::check`) laufen davor an einer Stelle in `admin::route_in_lang`, CSS und Schrift sind eingebettet. Diagramme (`src/charts.rs`) sind serverseitiges SVG ohne Skript. Die Content-Security-Policy erlaubt kein Inline-CSS, deshalb nur SVG-Attribute.
- Anmeldung: Passwort (PBKDF2-SHA256, 600 000 Runden, gehasht in `ostrich.db`; ältere Hashes werden beim Login erneuert) für den Admin und für Nutzer, Sitzungs-Cookie, Sperre je Adresse nach 5 Fehlversuchen für 15 Minuten, bei vielen Fehlversuchen insgesamt nur stärkere Bremse, nie eine Sperre für alle (die Gegenstelle kommt aus der Verbindung, `X-Forwarded-For` zählt nur von `trusted_proxies`), Origin-Prüfung bei POST.
- REST-API (`src/api.rs`): Bearer-Token, kein Cookie, daher kein CSRF-Thema. Die CLI (`src/ctl.rs`) ist ein dünner Client darauf.

## Karte

Die Karte ist immer eingebaut und standardmäßig ausgeschaltet. Ist sie über `map_enabled` oder die Einstellungen aktiv, schlägt Ostrich bei erlaubten Antworten das Land und die Stadt der Ziel-IP in der Standort-Datenbank nach (DB-IP Lite City, monatlich geladen nach `data/geo/`, grob 130 MB Download, geschätzt 100 bis 200 MB RAM, nicht gemessen). Geblockte Anfragen haben keinen Standort. Die Karte selbst ist serverseitig erzeugtes SVG (Natural Earth, Public Domain). Die Live-Ansicht holt neue Anfragen per `/map/events` und zeigt keine Domains, nur Gerät und Zielort.

## Dateien unter `data/`

| Datei | Inhalt |
|---|---|
| `ostrich.toml` | Config (von dir) |
| `ostrich.db` (SQLite) | Profile mit Regeln und Listen, Geräte (Schlüssel als Hash), Nutzer (Passwort-Hash), Admin-Passwort-Hash, in der UI geänderte Einstellungen |
| `stats.json` | Statistik, 30 Tage |
| `cache.json` | Cache-Sicherung |
| `log.db` | Query-Log (SQLite). Alte `log/*.ndjson.gz` werden beim Start übernommen und zu `*.imported` |
| `list-*.txt` | heruntergeladene Blocklisten |
| `geo/` | Standort-Datenbank (nur mit Karte) |
| Zertifikate | bei ACME |
