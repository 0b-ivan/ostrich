# Betrieb

## Ports

| Port | Dienst | Hinweis |
|---|---|---|
| 443 (oder `listen`) | DoH | nach außen, TLS |
| 853/tcp | DoT | nach außen, braucht Wildcard-Zertifikat |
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

Ostrich hört bei aktiver ACME-Konfiguration selbst TLS. Mit `tls_cert` und `tls_key` ersetzt du das durch eigene Dateien, ohne beides läuft DoH als Klartext-HTTP (dann entfällt `tls_insecure_skip_verify` und `https://`). DoT (Port 853) hört direkt, es geht nicht über einen HTTP-Proxy.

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
- iOS und Android haben kein Ausweichen auf einen zweiten DNS-Server, wenn das DoH-Profil aktiv ist. Fällt Ostrich aus, ist das Internet des Geräts weg. Überwache `https://dns.example.com/healthz` extern (503 bei Upstream-Ausfall) und plane einen zweiten Node, wenn das nicht reicht ([Zweiter Node](konfiguration.md#zweiter-node)). Ein zweiter Node auf demselben Server schützt nicht vor einem Ausfall des Servers.
- Ostrich ist zustandsarm: Neustart dauert Sekunden, der Cache kommt von der Platte, Vorwärmen füllt ihn nach.

## Updates und Sicherung

- Update mit dem fertigen Image: `docker compose pull && docker compose up -d` im Ordner `deploy/`. Hat sich etwas in `deploy/` geändert (neue Dienste wie Unbound, Konfigurationsdateien), vorher im Checkout `git pull`, sonst fehlen sie. `data/` bleibt erhalten. Das Compose-File nutzt einen festen Versions-Tag (`ghcr.io/0b-ivan/ostrich:0.6.0`). Zum Aktualisieren den Tag ändern, dann `pull` und `up -d`. `:latest` zeigt auf das letzte geprüfte Release, `:main` auf den ungeprüften Stand der Entwicklung (nicht für den Betrieb).
- Sicherung vor jedem Update: `data/ostrich.db` (Profile, Geräte, Nutzer, Passwörter als Hash, Einstellungen) und `ostrich.toml`, am besten bei beendetem Ostrich kopieren (SQLite im WAL-Modus: die Dateien `ostrich.db-wal` und `-shm` gehören dazu). Oder als Textdatei: `ostrich state-export data/ sicherung.toml`. Stats und Cache sind verzichtbar.
- Beim ersten Start einer Version mit SQLite wird eine vorhandene `data/state.toml` in `data/ostrich.db` übernommen (ältere Stände zum Profil „Standard“, ohne Verhaltensänderung) und in `state.toml.migrated` umbenannt. Sie bleibt als Sicherung liegen. Das Query-Log wird ebenso übernommen: alte `data/log/*.ndjson.gz` werden in `data/log.db` eingelesen und zu `*.ndjson.gz.imported` umbenannt. `log.db` ist verzichtbar (nur Verlauf). Für einen Rückweg die `.imported`-Dateien zurückbenennen, neuere Einträge gehen dabei verloren.
- Der Container muss in `data/` schreiben dürfen (`ostrich.db`, `ostrich.db-wal`, `-shm`, `log.db`). Nach einem Fehler beim Start zuerst die Rechte von `data/` prüfen.
- Umzug auf einen anderen Server und Teilübertragungen: Einstellungen › Sicherung, siehe [Konfiguration](konfiguration.md#sicherung-export-und-import). Vor jedem Import legt Ostrich selbst eine Sicherung unter `data/backup/` an.
- Rollback auf eine Version ohne SQLite: Ostrich beenden, `ostrich state-export data/ data/state.toml` ausführen (zeigt den aktuellen Stand) und das Image-Tag auf den vorherigen Stand setzen. Wer nur die Datei aus der Übernahme will, kopiert `state.toml.migrated` zurück, verliert dann aber Änderungen seit dem Update.
- Sicherung einspielen (Datei aus `data/backup/` oder `state-export`): Ostrich beenden, `ostrich state-import data/ <Datei.toml>`, starten.
- Versionen und Änderungen: [Releases](https://github.com/0b-ivan/ostrich/releases) und `CHANGELOG.md`. Die Fußzeile der Oberfläche zeigt Version und Commit.

## Rauchtest nach einem Update

`scripts/smoke.sh <DoH-URL> [Admin-Ursprung]` braucht Python 3 und die vollständige HTTPS-Adresse eines Testgeräts. Die Adresse vertraulich behandeln. Das Skript braucht keinen API- oder Metrikzugang. Es ändert keine Einstellungen. Anfragen erscheinen wie üblich in Statistik und gegebenenfalls Log.

Voraussetzung ist eine bestehende Sperre für `blocked.test` mit NXDOMAIN. Der Test erwartet 200 auf `/healthz`, einen A-Eintrag für `example.com`, NXDOMAIN für `blocked.test` und 404 auf `/metrics` ohne Anmeldung. NXDOMAIN allein belegt bei einer reservierten Domain keine Filterwirkung. Der [Container-Test](entwicklung.md#testen) verwendet deshalb einen eigenen Upstream, der nur die erlaubte Anfrage beantwortet.

Bei getrennten Ports den Admin-Ursprung mit Schema und Port als zweites Argument angeben. Sonst prüft das Skript `/metrics` am DoH-Ursprung. Ein reiner DoH-Listener liefert dort unabhängig vom Admin-Zugang 404.

## Fehlersuche

| Beobachtung | Mögliche Ursache |
|---|---|
| `/healthz` 503 | beide Upstreams zuletzt ausgefallen, Netz prüfen |
| Wildcard-Zertifikat schlägt fehl | Cloudflare-Token ohne DNS:Edit, oder Zone falsch; erst `acme_directory = "staging"` |
| DoT verbindet nicht | Wildcard-Zertifikat fehlt oder `dot_domain` stimmt nicht mit dem Hostnamen überein |
| `/api/v1/…` gibt 404 | `api_token` fehlt, kürzer als 32 Zeichen oder falsch |
| Client-Adresse im Log ist die des Proxys | `trusted_proxies` enthält den Proxy nicht |
| Statistik zeigt keine Antwortzeiten für alte Tage | Antwortzeiten werden erst seit dem Update gesammelt |

## Eigener Resolver (Unbound)

Standardmäßig fragt Ostrich einen DoH-Anbieter (Quad9), der jede Domain sieht. Die Compose-Datei startet deshalb zusätzlich Unbound, einen lokalen rekursiven Resolver mit DNSSEC. Er lauscht nur auf `127.0.0.1:5335`, die Konfiguration liegt in `deploy/unbound/unbound.conf`.

Genutzt wird er erst, wenn du es willst:

1. Ostrich legt ihm die meistgefragten Domains aus deiner Statistik vor (alle 30 Minuten) und vergleicht ihn laufend mit dem Upstream, der gerade aktiv ist.
2. „Warm“ heißt: mindestens 50 Proben und 30 Minuten Beobachtung, mindestens 98 % beantwortet, Median höchstens 1,25 × aktiver Upstream + 10 ms.
3. Dann erscheint über die Glocke unter „Meldungen“ die Empfehlung mit dem Knopf „Auf Unbound umschalten“. Der bisherige Upstream bleibt Ausweichziel. Von selbst schaltet Ostrich nie um.

Den Stand (erreichbar, vorgewärmt, Proben, Mediane) zeigt die Meldungsseite (Glocke), auch ohne Empfehlung. Er steht ebenfalls in `GET /api/v1/notifications`.

- Unbound fragt die Root- und Domain-Server direkt, unverschlüsselt. Dein Hoster sieht diese Anfragen, Quad9 nicht mehr. Quad9s Filter für Schadseiten entfällt, Listen wie HaGeZi TIF fangen das meiste davon ab.
- Arbeitsspeicher: etwa 60 bis 100 MB mehr (Schätzung aus den Cache-Größen in der Konfiguration, nicht gemessen).
- Nicht gewollt: den Block `unbound` aus `docker-compose.yml` löschen und `shadow_upstream = ""` setzen. Ohne laufendes Unbound sieht Ostrich nur alle 10 Minuten nach und bleibt sonst still.
- Zweiter Node (`sync_from`): Die Upstream-Wahl wird mitgeschickt. Läuft dort kein Unbound, fällt der Node auf das Ausweichziel zurück.

## Meldungen

Die Glocke im Kopf neben „Abmelden“ zeigt einen Zähler, sobald etwas offen ist: neue Version verfügbar, Unbound ist warm. Jede Meldung lässt sich ausblenden. Die Versionsprüfung fragt alle 6 Stunden bei GitHub nach dem neuesten Release und lässt sich auf der Seite abschalten.
