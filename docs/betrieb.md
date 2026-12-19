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
- Setzt der Proxy die Admin-Oberfläche ins Internet, ist die Login-Sperre der einzige Schutz. Nutze ein langes Passwort (mindestens 10 Zeichen sind Pflicht) oder Cloudflare Access davor.
- `/metrics` und `/api/v1/` sind ohne Token nicht erreichbar (404). Die Tokens in `ostrich.toml` oder einer `.env`, nie im Repo.
- Passende Bindings und `X-Forwarded-For`: Vertraue nur Adressen deines Proxys (`trusted_proxies`), sonst lassen sich Client-Adressen fälschen.

## Sicherheit

- DoH-Schlüssel in der Adresse ist praktisch ein Zugangstoken. Wer ihn kennt, kann Ostrich nutzen und dein Log füllen. In den Einstellungen rotierbar (der alte gilt 7 Tage weiter).
- Query-Logs sind sensibel. Standard sind 7 Tage. Stelle den Umfang auf „Nur Geblocktes“ oder „Aus“, wenn du das Log nicht brauchst.
- Das Container-Image läuft ohne Root im Normalfall, im Compose mit host network als Root nur mit `NET_BIND_SERVICE` und `cap_drop: ALL`, schreibgeschützt, `no-new-privileges`.
- Der Upstream sieht jede Domain. Quad9 und Cloudflare Security filtern zusätzlich Schadseiten.

## Ausfallsicherheit

- Setze `upstream_fallback` (oder in der Oberfläche ein Ausweichziel). Ohne Fallback fällt DNS aus, sobald der Upstream hakt. Serve-Stale überbrückt nur bereits bekannte Namen.
- iOS und Android haben kein Ausweichen auf einen zweiten DNS-Server, wenn das DoH-Profil aktiv ist. Fällt Ostrich aus, ist das Internet des Geräts weg. Überwache `https://dns.example.com/healthz` extern (503 bei Upstream-Ausfall) und plane einen zweiten Node, wenn das nicht reicht.
- Ostrich ist zustandsarm: Neustart dauert Sekunden, der Cache kommt von der Platte, Vorwärmen füllt ihn nach.

## Updates und Sicherung

- Update: `git pull`, dann `docker compose up -d --build` im Ordner `deploy/`. `data/` bleibt erhalten. Der erste Build dauert einige Minuten.
- Sicherung: `data/state.toml` (Regeln, Listen, Passwort, Einstellungen) und `ostrich.toml`. Stats, Cache und Log sind verzichtbar.
- Rollback: zurück auf den vorherigen Commit und neu bauen. `state.toml` ist abwärtskompatibel, neue Felder fehlen dann einfach.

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
