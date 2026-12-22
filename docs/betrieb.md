# Betrieb

## Ports

| Port | Dienst | Hinweis |
|---|---|---|
| 443 (oder `listen`) | DoH | nach außen, TLS |
| 853/tcp | DoT | nach außen, braucht Wildcard-Zertifikat |
| 853/udp | DoQ | optional (`doq_listen`), nach außen, gleiches Zertifikat wie DoT. Die Firewall muss UDP 853 eigens freigeben |
| 53 | klassisches DNS | **nicht** ins Internet öffnen (Verstärkungsangriffe), nur LAN oder Loopback; Ostrich erlaubt ohnehin nur `dns_allow` |
| 8080 (`admin_listen`) | Admin und API | nur lokal oder hinter einem Proxy mit TLS |

## Reverse-Proxy (Caddy)

Läuft auf dem Server schon ein Proxy auf Port 443, bedient er DoH und die Oberfläche unter einer Domain, und Ostrich hört nur intern. Beispiel (Platzhalter ersetzen):

```
dns.example.com {
    # DoH
    handle /dns-query/* {
        reverse_proxy https://172.17.0.1:9453 {
            transport http {
                tls_insecure_skip_verify   # internes Zertifikat von Ostrich, nur auf dem Host-Netz
            }
        }
    }
    handle /healthz {
        reverse_proxy https://172.17.0.1:9453 {
            transport http {
                tls_insecure_skip_verify
            }
        }
    }
    # Admin-Oberfläche und API
    handle {
        reverse_proxy 127.0.0.1:8080
    }
}
```

Dazu in `ostrich.toml`:

```toml
listen = "172.17.0.1:9453"       # nur das Docker-Netz des Proxys, nicht 0.0.0.0
trusted_proxies = ["172.17.0.0/16"]   # damit X-Forwarded-For für die Client-Adresse zählt
admin_listen = "127.0.0.1:8080"
```

Ostrich hört bei aktiver ACME-Konfiguration selbst TLS. Mit `tls_cert` und `tls_key` ersetzt du das durch eigene Dateien, ohne beides läuft DoH als Klartext-HTTP (dann entfällt `tls_insecure_skip_verify` und `https://`). DoT (Port 853) und DoQ (UDP 853) hören direkt, sie gehen nicht über einen HTTP-Proxy.

Wichtig:
- Setzt der Proxy die Admin-Oberfläche ins Internet, ist die Login-Sperre der einzige Schutz. Nutze ein langes Passwort (mindestens 10 Zeichen sind Pflicht). Alternativ SSO (Authentik, Keycloak) mit abgeschaltetem Passwort-Login.
- `/metrics` und `/api/v1/` sind ohne Token nicht erreichbar (404). Die Tokens in `ostrich.toml` oder einer `.env`, nie im Repo.
- Passende Bindings und `X-Forwarded-For`: Vertraue nur Adressen deines Proxys (`trusted_proxies`), sonst lassen sich Client-Adressen fälschen.

## Sicherheit

- DoH-Schlüssel in der Adresse ist praktisch ein Zugangstoken. Wer ihn kennt, kann Ostrich nutzen und dein Log füllen. In den Einstellungen rotierbar (der alte gilt 7 Tage weiter).
- Mehrere Nutzer: Der Admin sieht von Nutzern standardmäßig nur Zähler, Kinderprofile ausgenommen ([Mehrere Nutzer](konfiguration.md#mehrere-nutzer)). Nutzer dürfen nur öffentliche https-Listen eintragen, keine Dateipfade und keine internen Adressen.
- Query-Logs sind sensibel. Standard sind 7 Tage. Stelle den Umfang auf „Nur Geblocktes“ oder „Aus“, wenn du das Log nicht brauchst.
- Das Container-Image läuft ohne Root im Normalfall, im Compose mit host network als Root nur mit `NET_BIND_SERVICE` und `cap_drop: ALL`, schreibgeschützt, `no-new-privileges`.
- Der Upstream sieht jede Domain. Quad9 und Cloudflare Security filtern zusätzlich Schadseiten.

## Ausfallsicherheit

- Setze `upstream_fallback` (oder in der Oberfläche ein Ausweichziel). Ohne Fallback fällt DNS aus, sobald der Upstream hakt. Serve-Stale überbrückt nur bereits bekannte Namen.
- iOS und Android haben kein Ausweichen auf einen zweiten DNS-Server, wenn das DoH-Profil aktiv ist. Fällt Ostrich aus, ist das Internet des Geräts weg. Überwache `https://dns.example.com/dns-query/_check` extern (echte DNS-Anfrage, 503 bei Ausfall, siehe [Überwachung](#überwachung)) und plane einen zweiten Node, wenn das nicht reicht ([Zweiter Node](konfiguration.md#zweiter-node)). Ein zweiter Node auf demselben Server schützt nicht vor einem Ausfall des Servers.
- Ostrich ist zustandsarm: Neustart dauert Sekunden, der Cache kommt von der Platte, Vorwärmen füllt ihn nach.

## Updates und Sicherung

- Update per Knopf: Unter „Meldungen“ (Glocke) steht bei einer neuen Version „Auf X.Y.Z aktualisieren“. Siehe [Update-Knopf](#update-knopf).
- Update von Hand mit dem fertigen Image: im Ordner `deploy/` `./update.sh X.Y.Z`. Das Skript holt zuerst das Image (gibt es die Version noch nicht, bleibt alles unverändert und Ostrich läuft weiter), sichert die Datenbank online per SQLite-`.backup` nach `data/backup/update-<alt>-<Zeit>/` (die letzten drei bleiben), setzt `OSTRICH_VERSION` in `.env` und tauscht den Container. Die Lücke ist nur der Neustart, wenige Sekunden. Läuft die neue Version nicht an, kommt die alte mit den gesicherten Daten zurück. Die Compose-Datei baut nie selbst: Fehlt ein Image, bricht Compose ab, statt Ostrich zu stoppen und zu bauen. Ohne `OSTRICH_VERSION` gilt der feste Tag in `docker-compose.yml`. `:latest` zeigt auf das letzte geprüfte Release, `:main` auf den ungeprüften Stand der Entwicklung (nicht für den Betrieb). Ein Wechsel ganz ohne Lücke (zwei Instanzen parallel) geht nicht: Beide würden dieselbe Datenbank und denselben Zustand schreiben.
- Sicherung vor jedem Update: `data/ostrich.db` (Profile, Geräte, Nutzer, Passwörter als Hash, Einstellungen) und `ostrich.toml`, am besten bei beendetem Ostrich kopieren (SQLite im WAL-Modus: die Dateien `ostrich.db-wal` und `-shm` gehören dazu). Oder als Textdatei: `ostrich state-export data/ sicherung.toml`. Stats und Cache sind verzichtbar.
- Beim ersten Start einer Version mit SQLite wird eine vorhandene `data/state.toml` in `data/ostrich.db` übernommen (ältere Stände zum Profil „Standard“, ohne Verhaltensänderung) und in `state.toml.migrated` umbenannt. Sie bleibt als Sicherung liegen. Das Query-Log wird ebenso übernommen: alte `data/log/*.ndjson.gz` werden in `data/log.db` eingelesen und zu `*.ndjson.gz.imported` umbenannt. `log.db` ist verzichtbar (nur Verlauf). Für einen Rückweg die `.imported`-Dateien zurückbenennen, neuere Einträge gehen dabei verloren.
- Der Container muss in `data/` schreiben dürfen (`ostrich.db`, `ostrich.db-wal`, `-shm`, `log.db`). Nach einem Fehler beim Start zuerst die Rechte von `data/` prüfen.
- Umzug auf einen anderen Server und Teilübertragungen: Einstellungen › Sicherung, siehe [Konfiguration](konfiguration.md#sicherung-export-und-import). Vor jedem Import legt Ostrich selbst eine Sicherung unter `data/backup/` an.
- Rollback auf eine Version ohne SQLite: Ostrich beenden, `ostrich state-export data/ data/state.toml` ausführen (zeigt den aktuellen Stand) und das Image-Tag auf den vorherigen Stand setzen. Wer nur die Datei aus der Übernahme will, kopiert `state.toml.migrated` zurück, verliert dann aber Änderungen seit dem Update.
- Sicherung einspielen (Datei aus `data/backup/` oder `state-export`): Ostrich beenden, `ostrich state-import data/ <Datei.toml>`, starten.
- Versionen und Änderungen: [Releases](https://github.com/0b-ivan/ostrich/releases) und `CHANGELOG.md`. Die Fußzeile der Oberfläche zeigt Version und Commit.

## Update-Knopf

Ostrich kann sich nicht selbst austauschen und bekommt bewusst keinen Docker-Zugriff: Der Docker-Socket ist Root auf dem Host, hinter einer Weboberfläche im Internet wäre ein Login-Fehler damit eine Übernahme des Servers. Stattdessen gibt es zwei Teile:

- **Ostrich** legt nach dem Klick nur die Datei `data/update/request.json` ab (nur Admin, Same-Origin-Prüfung). Die Version muss die neueste sein, die Ostrich von GitHub kennt, und neuer als die laufende.
- **Updater** (Container `updater`, Quelltext in `deploy/updater/`, ein Shell-Skript) hat keinen Port. Er ist der einzige mit Docker-Socket und holt die Datei ab. Ablauf: Version prüfen (Form `X.Y.Z`, veröffentlichtes Release bei GitHub, kein Entwurf, keine Vorabversion, neuer als die laufende, Anfrage nicht älter als 10 Minuten) → Image laden (scheitert das, wurde nichts verändert) → Ostrich anhalten → `data/` nach `data/backup/update-<alt>-<Zeit>.tar.gz` sichern (die letzten drei bleiben) → `OSTRICH_VERSION` in `.env` setzen → starten → `/healthz` von innen prüfen (drei grüne Antworten, kein Neustart des Containers, bis 150 s). Sonst: Ostrich anhalten, `data/` aus der Sicherung zurückspielen, alten Tag setzen, starten. Das Ergebnis (`data/update/status.json`) zeigt die Oberfläche unter „Meldungen“.

Einrichten (einmal, auf dem Server): `git pull`, in `deploy/.env` `OSTRICH_DEPLOY_DIR=<absoluter Pfad von deploy/>` setzen, dann `docker compose up -d` (baut den Updater). Der Knopf erscheint, sobald der Updater läuft.

Grenzen:
- Getauscht wird nur das Image. Ändert ein Release Dateien in `deploy/` (Compose, Unbound), steht das in den Release-Notizen: dann vorher `git pull`.
- Der Updater läuft als Root mit Docker-Socket und hat Netz nach außen (GitHub-Abfrage; das Image zieht der Docker-Daemon). Wer das nicht will, löscht den Block `updater` aus `docker-compose.yml`. Der Knopf verschwindet dann, Updates gehen von Hand.
- Er rollt auf die Version davor zurück, nicht weiter. Das Ergebnis bei Misslingen steht unter „Meldungen“ und in `docker compose logs updater`.
- Kommt nach dem Zurückrollen auch die alte Version nicht hoch, bleibt der Zustand stehen (Status „Fehlgeschlagen“, Sicherung liegt in `data/backup/`).
- Zum Ausprobieren ohne Docker: `tests/updater.sh` (Docker-Stellvertreter).

## Rauchtest nach einem Update

`scripts/smoke.sh <DoH-URL> [Admin-Ursprung]` braucht Python 3 und die vollständige HTTPS-Adresse eines Testgeräts. Die Adresse vertraulich behandeln. Das Skript braucht keinen API- oder Metrikzugang. Es ändert keine Einstellungen. Anfragen erscheinen wie üblich in Statistik und gegebenenfalls Log.

Voraussetzung ist eine bestehende Sperre für `blocked.test` mit NXDOMAIN. Der Test erwartet 200 auf `/healthz`, einen A-Eintrag für `example.com`, NXDOMAIN für `blocked.test` und 404 auf `/metrics` ohne Anmeldung. NXDOMAIN allein belegt bei einer reservierten Domain keine Filterwirkung. Der [Container-Test](entwicklung.md#testen) verwendet deshalb einen eigenen Upstream, der nur die erlaubte Anfrage beantwortet.

Bei getrennten Ports den Admin-Ursprung mit Schema und Port als zweites Argument angeben. Sonst prüft das Skript `/metrics` am DoH-Ursprung. Ein reiner DoH-Listener liefert dort unabhängig vom Admin-Zugang 404.

## Fehlersuche

| Beobachtung | Mögliche Ursache |
|---|---|
| `/healthz` 503 | beide Upstreams zuletzt ausgefallen, Netz prüfen |
| Wildcard-Zertifikat schlägt fehl | Cloudflare-Token ohne DNS:Edit, oder Zone falsch; erst `acme_directory = "staging"` |
| DoQ verbindet nicht | UDP 853 in der Firewall nicht offen (TCP 853 reicht nicht), `doq_listen` fehlt, oder der Client kann kein DoQ (iOS, Android, Windows nicht von Haus aus) |
| DoT verbindet nicht | Wildcard-Zertifikat fehlt oder `dot_domain` stimmt nicht mit dem Hostnamen überein |
| `/api/v1/…` gibt 404 | `api_token` fehlt, kürzer als 32 Zeichen oder falsch |
| Client-Adresse im Log ist die des Proxys | `trusted_proxies` enthält den Proxy nicht |
| Statistik zeigt keine Antwortzeiten für alte Tage | Antwortzeiten werden erst seit dem Update gesammelt |

## DoQ (DNS über QUIC)

Mit `doq_listen = "0.0.0.0:853"` und `dot_domain` lauscht Ostrich auf UDP 853 (RFC 9250). Hostnamen, Zertifikat, Geräteschlüssel, Filterkette, Anfragegrenze und Log sind dieselben wie bei DoT; im Log und in der Gerätetabelle steht „DoQ“. Der Entzug eines Schlüssels wirkt auch auf offene Verbindungen. Gegen gefälschte Absender fordert Ostrich vor der Antwort eine Adressprüfung (QUIC Retry), der erste Verbindungsaufbau dauert dadurch eine Runde länger.

- **Firewall:** UDP 853 muss eigens geöffnet werden, TCP 853 (DoT) reicht nicht. Im Compose-Betrieb mit `network_mode: host` ist sonst nichts zu ändern.
- **Clients:** iOS, Android, Windows und systemd-resolved können **kein** DoQ. Es braucht die AdGuard-Apps („Eigener DNS-Server“ mit `quic://<gerät>--<schlüssel>.<dot_domain>`), `dnsproxy` oder zum Testen `kdig @<host> +quic example.com`. Für das Handy ohne Zusatz-App bleiben DoH und DoT. Die Geräteseite zeigt die DoQ-Adresse und sagt das ebenfalls.
- **Abschalten:** `doq_listen` leeren und neu starten. Ein Schalter in der Oberfläche fehlt bewusst, wie bei DoT.
- **Überwachung:** Uptime Kuma kennt keinen UDP-Monitor; die DoH-Prüfung (`/dns-query/_check`) deckt Ostrich ab, nicht die Firewall-Freigabe von UDP 853.

## Block-Empfehlungen

Ostrich schlägt jedem Nutzer vor, welche durchgelassenen Domains er blocken sollte. Ein Vorschlag entsteht, wenn ein Gerät eine Domain im Log mindestens 3-mal aufgerufen hat, sie nicht geblockt wurde und die Dienste-Datenbank (AdGuard companiesdb, siehe [Konfiguration](konfiguration.md)) sie als Werbung, Webanalyse, Telemetrie oder App-Analyse führt. Die Vorschläge stehen je Profil unter „Meldungen“ (Glocke) mit Firma, Zweck, Zahl der Aufrufe und Gerät.

- „Blocken“ trägt die Domain (samt Subdomains) als Sperre in genau dieses Profil ein. „Behalten“ merkt sich die Ablehnung, die Domain kommt für dieses Profil nicht wieder. Von selbst ändert Ostrich nie etwas.
- Jeder sieht nur Vorschläge für seine eigenen Profile, gebildet aus den Anfragen seiner eigenen Geräte. Der Admin sieht die für seine eigenen Profile, nie die von Nutzern. Kinderprofile ändert nur der Admin, deshalb schlägt Ostrich dort nichts vor.
- Nur, was das Profil **heute** nicht regelt: Ostrich prüft jeden Vorschlag gegen den aktuellen Filter des Profils (Listen, Kategorien, Dienste, Sicherheit, Allow- und Deny-Regeln samt Unterdomains, Ausnahmelisten, auch Sperren mit Zeitplan). Was inzwischen geblockt oder ausdrücklich erlaubt ist, kommt nicht mehr vor, auch wenn es früher im Log durchging.
- Hauptseiten und Dienste, die man direkt nutzt, werden nie vorgeschlagen. Die companiesdb führt etwa google.com, facebook.com oder bing.com als Werbung. Deshalb fällt jede Domain heraus, deren Firma auch Dienste zum direkten Gebrauch betreibt (Video, Kundenkontakt, Soziales, E-Mail, Sonstiges), und eine feste Liste bekannter Hauptseiten (auch Länderversionen wie google.de). Das ist bewusst vorsichtig: Manche echten Tracker dieser Firmen (doubleclick.net) werden dadurch nicht vorgeschlagen, die fängt eine Werbeliste.
- „Blocken“ sperrt die Domain **mit allen Subdomains**.
- **Was beim Blocken passiert.** Unter jedem Vorschlag steht ein fester Hinweis je Kategorie (Werbung, Webanalyse, Telemetrie, App-Analyse), was das Blocken meist bewirkt. Er kommt aus Ostrich, nicht aus der KI.
- **Erklären.** Ist die KI eingeschaltet und das Budget nicht leer, gibt es den Knopf „Erklären“. Er fragt die KI, wer hinter der Domain steckt und was beim Blocken ausfallen kann, und sendet nur den Domainnamen mit Firma und Kategorie aus der Datenbank, nie Gerät, Nutzer oder Zeit. Die Kosten gehen auf das Budget des Nutzers. Nur Domains, die dem Nutzer gerade empfohlen werden, lassen sich erklären.
- **Die Erklärung liegt danach in der Datenbank** (`data/services/ai.db`, Tabelle `ai_explain`), für alle Nutzer gleich und ohne Bezug zu Nutzer oder Gerät. Sie steht auch bei ausgeschalteter KI da, mit Datum. Die KI wird für dieselbe Domain nicht noch einmal gefragt.
- **Ablauf wie eine DNS-TTL.** Eine Erklärung gilt 90 Tage (14 Tage, wenn die KI unsicher war) und sofort nicht mehr, wenn sich Firma oder Kategorie der Domain in der Dienste-Datenbank ändern. Abgelaufene Erklärungen bleiben sichtbar („veraltet“) und werden im Hintergrund erneuert, aber nur, wenn jemand die Meldungen ansieht und die KI benutzt werden darf (an, Budget und Tageslimit nicht erreicht). Sonst bleibt der alte Text stehen. Erneuerungen kosten wie jede Anfrage. Der Admin kann mit „Neu erklären“ jederzeit eine neue Erklärung anfordern.
- **Liste statt Einzelsperren.** Deckt eine Kategorie, die das Profil noch nicht nutzt, mindestens 3 und mindestens die Hälfte der empfohlenen Domains ab („Die Liste Werbung hätte 34 von 40 schon geblockt“), steht sie oben als ein Klick zum Einschalten. Gemessen wird nur an Kategorien, die der Server schon geladen hat, weil ein Profil sie nutzt. Für eine Empfehlung lädt Ostrich nichts herunter.
- **24 Stunden testen.** „24 h testen“ sperrt die Domain für einen Tag und hebt die Sperre danach von selbst auf. Unter Meldungen steht die Frage, ob alles lief: dauerhaft blocken oder zurücknehmen (nach Ablauf 7 Tage lang „Doch dauerhaft blocken“ oder „Ausblenden“). Ostrich erkennt nicht selbst, ob eine App kaputtgeht, DNS sieht nur Anfragen.
- Domains mit einer Regel im Profil (Erlauben oder Blocken, auch als Eltern- oder Unterdomain) kommen nicht vor. Ohne Log (Modus „aus“ oder „nur geblockt“) gibt es keine Vorschläge, ohne geladene Dienste-Datenbank (`services_db = false`) ebenfalls nicht.
- Die Auswahl geht nur nach der Datenbank, nicht nach der KI-Einordnung. Fehltreffer sind möglich (manche Dienste brauchen ihre Telemetrie-Domain), darum entscheidet der Nutzer.

![Block-Empfehlungen am Desktop](img/block-empfehlungen.png)

## Ländersperre

Pro Profil unter Sicherheit, standardmäßig aus. Zwei Wege, die sich ergänzen:

- **Nach Endung** (`ru`, `cn`): sperrt Namen wie `shop.ru` sofort, ohne Datenbank. Das ist ein Namenstreffer wie eine Liste.
- **Nach Serverstandort** (`RU`, `CN`): sperrt Namen, deren Antwortadresse laut Standort-Datenbank in einem der Länder liegt, auch wenn der Name auf `.com` endet. Das geht erst nach der Auflösung. Ostrich prüft es für das Profil bei jeder Auslieferung, auch bei Cache-Treffern. Der gemeinsame Cache bleibt unverändert, andere Profile bekommen dieselbe Antwort wie vorher. Die Standort-Datenbank (rund 130 MB) gibt es nur, wenn die Karte an ist. Ohne sie wirkt nur die Sperre nach Endung, die Oberfläche sagt das.

Allow-Regeln gewinnen immer. Im Log steht „Land: .ru“ bzw. „Land: RU“. Der Standort einer Adresse ist eine Schätzung, und viele normale Dienste laufen in den USA oder Irland. Wer sie sperrt, bekommt eine Warnung und muss mit kaputten Apps rechnen.

## Anomalie-Erkennung

Feste Regeln, keine KI, und sie **blockt nie**: Sie meldet nur (Glocke und ntfy, Art „Auffälliges DNS-Verhalten“ in den Benachrichtigungen). Gezählt wird pro Gerät in Fenstern von 10 Minuten, nur im Arbeitsspeicher. Drei Regeln:

- **Viele NXDOMAIN:** mindestens 80 Anfragen, die Hälfte oder mehr „gibt es nicht“. Typisch für Schadprogramme mit Domain-Generator, aber auch für kaputte Apps.
- **DNS-Tunnel:** mindestens 30 verschiedene Namen mit einer Label von 20 Zeichen oder mehr unter einer Domain. Manche Dienste (Sicherheitsprüfung, Cloud-Speicher) sehen genauso aus und sind harmlos.
- **Ausreißer:** mehr als das 8-Fache der eigenen üblichen Menge des Geräts (mindestens 1000 Anfragen). Erst ab einem Tag Beobachtung, damit ein neues Gerät nicht sofort auffällt.

„Gerät fragt eine neue Domain“ wird bewusst nicht gemeldet, das passiert ständig. Dasselbe Gerät und dieselbe Art melden höchstens alle 6 Stunden. Die Basislinie liegt nur im Arbeitsspeicher und beginnt nach einem Neustart neu.

**Die ersten 14 Tage laufen still.** Funde werden nur gezählt. Danach meldet Ostrich, und einmal steht da, wie viele Funde es in der stillen Phase gab. Sind es viele, sind die Regeln für dein Netz zu empfindlich.

Wer sieht was: Nutzer sehen nur Funde ihrer eigenen Geräte, mit Domain. Der Admin sieht Funde aller Geräte, bei Nutzern ohne Log-Freigabe aber nur Gerätename und Zähler, nie die Domain. Das gilt auch für die ntfy-Meldung.

## Eigener Resolver (Unbound)

Standardmäßig fragt Ostrich einen DoH-Anbieter (Quad9), der jede Domain sieht. Die Compose-Datei startet deshalb zusätzlich Unbound, einen lokalen rekursiven Resolver mit DNSSEC. Er lauscht nur auf `127.0.0.1:5335`, die Konfiguration liegt in `deploy/unbound/unbound.conf`.

Genutzt wird er erst, wenn du es willst:

1. Ostrich legt ihm die meistgefragten Domains aus deiner Statistik vor (alle 30 Minuten) und vergleicht ihn laufend mit dem Upstream, der gerade aktiv ist.
2. „Warm“ heißt: mindestens 50 Proben und 30 Minuten Beobachtung, mindestens 98 % beantwortet, Median höchstens 1,25 × aktiver Upstream + 10 ms.
3. Dann erscheint über die Glocke unter „Meldungen“ die Empfehlung mit dem Knopf „Auf Unbound umschalten“. Der bisherige Upstream bleibt Ausweichziel. Von selbst schaltet Ostrich nie um.

Auch Nutzer bekommen die Empfehlung, aber je Profil und nach ihrem eigenen Verkehr: Ostrich legt Unbound die meistgefragten Domains des Profils aus dessen Log (letzte 7 Tage, mindestens 30, höchstens 150 Domains) vor und vergleicht stichprobenweise mit dem Upstream des Profils. Nach mindestens 30 Minuten und 30 Proben (98 % beantwortet, höchstens 1,25 × so langsam + 10 ms) erscheint in der Glocke des Nutzers „Unbound ist für <Profil> warm“ mit dem Knopf „Profil auf Unbound umschalten“. Ist das Log aus, gibt es keine Empfehlung. Die Domains verlassen den Server nicht und stehen nirgends in der Oberfläche.

Den Stand (erreichbar, vorgewärmt, Proben, Mediane) zeigt die Meldungsseite (Glocke), auch ohne Empfehlung. Er steht ebenfalls in `GET /api/v1/notifications`.

- Unbound fragt die Root- und Domain-Server direkt, unverschlüsselt. Dein Hoster sieht diese Anfragen, Quad9 nicht mehr. Quad9s Filter für Schadseiten entfällt, Listen wie HaGeZi TIF fangen das meiste davon ab.
- Arbeitsspeicher: etwa 60 bis 100 MB mehr (Schätzung aus den Cache-Größen in der Konfiguration, nicht gemessen).
- Nicht gewollt: den Block `unbound` aus `docker-compose.yml` löschen und `shadow_upstream = ""` setzen. Ohne laufendes Unbound sieht Ostrich nur alle 10 Minuten nach und bleibt sonst still.
- Zweiter Node (`sync_from`): Die Upstream-Wahl wird mitgeschickt. Läuft dort kein Unbound, fällt der Node auf das Ausweichziel zurück.

## Überwachung

Einstellungen → **Überwachung** (nur Admin) hat zwei Teile.

**Benachrichtigungen.** Ostrich schickt Meldungen per [ntfy](https://ntfy.sh) (kostenlos, ohne Konto, auch selbst zu hosten) und/oder per Webhook. Eingerichtet wird alles in der Oberfläche, es gibt keine Config-Schlüssel. Ein Lauf alle 30 Sekunden meldet nur **Wechsel**, nie denselben Zustand zweimal:

| Art | Wann |
|---|---|
| Upstream | Haupt-Upstream oder alle Upstreams antworten auf zwei Prüfungen im Abstand von einer Minute nicht (Ostrich fragt sie selbst an, unabhängig vom Verkehr); danach die Entwarnung |
| Neue Version | einmal je Version, nur bei eingeschalteter Versionsprüfung |
| Zertifikat | 14 und 3 Tage vor Ablauf (die Erneuerung beginnt bei 30 Tagen, die Meldung heißt: sie klappt nicht) |
| Listen-Update | eine Blockliste ließ sich nicht laden (Fehlertext bleibt deutsch) |
| Anfragegrenze | mehr als 1000 verworfene Anfragen in 5 Minuten, danach eine Stunde Ruhe |

Jede Art ist einzeln abschaltbar; der Knopf „Testmeldung senden“ geht immer an alle Kanäle, die Seite zeigt die letzten Zustellungen samt Fehler. Fehlgeschlagene Zustellungen werden nach 5 Sekunden einmal wiederholt. Die Sprache der Meldungen (Deutsch/Englisch) ist eine eigene Einstellung. Die Meldungen nennen nie Domains aus dem Log.

- **ntfy**: Server (leer = `https://ntfy.sh`), Topic, optional Zugriffstoken. Ostrich schickt JSON an den Server (Priorität 3 normal, 4 Warnung, 5 Ausfall). Auf ntfy.sh ist das Topic das einzige Passwort: ein langes Zufallstopic nehmen (die Seite schlägt eines vor).
- **Webhook**: JSON per POST mit `source`, `version`, `event` (`upstream_down`, `upstream_partial`, `upstream_ok`, `update_available`, `cert_expiring`, `list_failed`, `rate_limit`, `test`), `kind`, `level` (`ok`, `info`, `warning`, `critical`), `title`, `message`, `time` (Unix-Sekunden). Zusätzlich `text` und `content` mit „Titel: Text“, damit Slack, Mattermost und Discord die Meldung direkt anzeigen.
- Topic, Token und Webhook-Adresse liegen in der Datenbank, stehen nicht in der Sicherungsdatei und werden in der Oberfläche nie wieder angezeigt (leer lassen = behalten).

**Uptime Kuma.** `GET /dns-query/_check` löst `example.com` über die Upstream-Kette des Standardprofils auf, am Cache vorbei, ohne Log und Statistik, und prüft die Antwort wie jede andere. Antwort `200 dns ok 23 ms` oder `503 dns fail: <Grund>`. Ohne Schlüssel erreichbar (es verrät nichts außer ok/Fehler); das Ergebnis gilt 10 Sekunden, häufiges Abfragen belastet den Upstream nicht. Der Pfad liegt unter `/dns-query`, damit ein Reverse-Proxy, der nur diesen Pfad an Ostrich weitergibt, ihn mitnimmt. Er deckt Reverse-Proxy, Zertifikat, Ostrich und Upstream ab. Die Seite zeigt die Angaben passend zur eingestellten Domain zum Kopieren: Monitor-Typ „HTTP(s) - Keyword“, URL, Schlüsselwort `dns ok`, Intervall 60 s. Für DoT zusätzlich ein „TCP-Port“-Monitor auf Port 853. Läuft Kuma auf demselben Server wie Ostrich, merkt es einen Serverausfall nicht: Dann zusätzlich von außen überwachen. `/healthz` bleibt bestehen (Prozess lebt; auf dem DoH-Port 503, wenn kein Upstream erreichbar ist).

## Meldungen

Die Glocke im Kopf neben „Abmelden“ zeigt einen Zähler, sobald etwas offen ist: neue Version verfügbar, Unbound ist warm. Jede Meldung lässt sich ausblenden. Die Versionsprüfung fragt alle 6 Stunden bei GitHub nach dem neuesten Release und lässt sich auf der Seite abschalten.
