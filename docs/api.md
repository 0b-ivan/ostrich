# REST-API, CLI, Monitoring

`/api/v1/` auf dem Admin-Port, nur mit `api_token` (mindestens 32 Zeichen) als `Authorization: Bearer`. Ohne gültiges Token antwortet jeder Pfad mit 404.

<!-- api:start -->
| Aufruf | Zweck |
|---|---|
| `GET /api/v1/status` | Zähler von heute, Version |
| `GET /api/v1/stats?days=1..30` | Zähler, Top-Domains und geschätzte Ersparnis (`saved_bytes_estimate`, nur Schätzung) |
| `GET /api/v1/log?limit=n` | Anfragen, neueste zuerst. Optional q (Teil der Domain oder des Geräts), device, action (block oder allow), since (Unix-Sekunden), before (Wert von next aus der letzten Antwort). Antwort: events und next (Zahl für die nächste Seite oder null) |
| `GET /api/v1/notifications` | offene Meldungen (neue Version, Empfehlung für den lokalen Resolver) und dessen Zustand |
| `GET /api/v1/sync` | geteilter Stand für Folge-Nodes (ohne Admin-Passwort) |
| `GET /api/v1/profiles` | alle Profile mit Geräten und Einstellungen |
| `POST /api/v1/profiles` | `{"name":"Kinder","from":"standard"}` (`from` optional, kopiert ein Profil) |
| `POST /api/v1/profiles/rename` | `{"id":"kinder","name":"Kids"}` |
| `DELETE /api/v1/profiles?id=kinder` | Profil löschen, seine Geräte wechseln zu „standard“ |
| `GET /api/v1/profile?profile=kinder` | ein Profil im Detail |
| `GET /api/v1/templates` | Profilvorlagen (`werbung`, `standard`, `streng`, `kind`, `fokus`); anlegen mit `from: "vorlage:kind"` |
| `GET /api/v1/export?parts=profiles,devices,users,settings&profile=kinder` | Konfiguration als Datei (JSON). Teile: `profiles`, `rules`, `lists`, `devices`, `users`, `settings`, `admin`; ohne `parts` alles außer `admin`; `profile` schränkt ein. Enthält Hashes von Geräteschlüsseln und Passwörtern: vertraulich |
| `POST /api/v1/import?parts=profiles&apply=1` | Exportdatei als Body (bis 2 MiB). Ohne `apply=1` nur Vorschau, mit `apply=1` wird der alte Stand gesichert und übernommen |
| `GET /api/v1/users` | Nutzer mit Profilen |
| `POST /api/v1/users` | `{"id":"anna","password":"…(mind. 10 Zeichen)","kid":false}` |
| `POST /api/v1/users/password` | `{"id":"anna","password":"…"}` |
| `DELETE /api/v1/users?id=anna` | Nutzer löschen, Profile gehen an den Admin |
| `POST /api/v1/password-login` | `{"enabled":true}` schaltet den Passwort-Login der Weboberfläche wieder ein (Notausgang). Abschalten geht nur in der Oberfläche nach einer SSO-Anmeldung. |
| `GET /api/v1/devices` | Geräte mit Profil |
| `POST /api/v1/devices/profile` | `{"name":"handy","profile":"kinder"}` |
| `GET /api/v1/rules` | Regeln |
| `POST /api/v1/rules` | `{"kind":"allow\|deny","pattern":"x.com"}` |
| `DELETE /api/v1/rules?pattern=x.com` | Regel löschen |
| `GET /api/v1/lists` | Listen mit Status |
| `POST /api/v1/lists` | `{"name":"…","url":"https://…"}` |
| `DELETE /api/v1/lists?url=…` | Liste entfernen |
| `POST /api/v1/lists/toggle` | `{"url":"…"}` |
| `POST /api/v1/lists/reload` | Listen neu laden |
| `POST /api/v1/categories` | `{"id":"werbung","enabled":true}` |
| `POST /api/v1/services` | `{"id":"tiktok","enabled":true}` |
| `POST /api/v1/safesearch` | `{"google":true,"bing":true,"duckduckgo":true,"youtube":0\|1\|2}`, alle Felder optional |
| `POST /api/v1/rebinding` | `{"enabled":true\|false\|null}` (`null` = Wert aus der Konfiguration) |
| `POST /api/v1/cname` | `{"enabled":true\|false\|null}` Tracker-Tarnung per CNAME erkennen (`null` = an) |
| `POST /api/v1/idn` | `{"enabled":true\|false\|null}` gefälschte IDN-Domains blocken (`null` = an) |
<!-- api:end -->

Regeln, Listen, Kategorien, Dienste, Sichere Suche und Rebinding gelten je Profil. Alle diese Aufrufe nehmen `?profile=<id>` an. Ohne Angabe gilt das Profil „standard“, bei unbekannter Kennung kommt 404.

Kommandozeile (im selben Binary), alle Befehle:

<!-- ctl:start -->
```text
ostrich ctl <befehl>

  status                      Zähler von heute
  stats [tage]                Zähler und Top-Domains (1 bis 30 Tage)
  log [anzahl]                letzte Anfragen
  rules                       Regeln anzeigen
  allow <domain>              Domain immer erlauben
  deny <domain>               Domain immer blocken
  unrule <domain>             Regel löschen
  lists                       Listen anzeigen
  list-add <name> <url>       Liste hinzufügen
  list-del <url>              Liste entfernen
  list-toggle <url>           Liste an/aus
  list-reload                 Listen jetzt neu laden
  profiles                    Profile mit Geräten
  templates                   Profilvorlagen anzeigen
  profile-add <name> [von]    Profil anlegen, <von> = Profil-Kennung (Kopie) oder vorlage:<id>
  export [--parts a,b]        Konfiguration als JSON auf die Standardausgabe (vertraulich: enthält Hashes)
  import <datei> [--parts a,b] [--apply]
                              Exportdatei prüfen (Vorschau); mit --apply sichern und übernehmen
  profile-rename <id> <name>  Profil umbenennen
  profile-del <id>            Profil löschen
  devices                     Geräte mit Profil
  device-profile <gerät> <id> Gerät einem Profil zuordnen
  category <id> an|aus        Kategorie schalten
  service <id> an|aus         Dienst sperren oder freigeben
  users                       Nutzer anzeigen
  user-add <name> [--kind]    Nutzer anlegen (Passwort aus OSTRICH_NEW_PASSWORD)
  user-password <name>        Passwort setzen (aus OSTRICH_NEW_PASSWORD)
  user-del <name>             Nutzer löschen
  password-login on           Passwort-Login der Weboberfläche wieder einschalten

Umgebung: OSTRICH_TOKEN (api_token der Config), OSTRICH_URL (Standard http://127.0.0.1:8080)
Zusatz: --json gibt die rohe Antwort aus, --profile <id> wählt das Profil für
rules, allow, deny, unrule, lists, list-*, category, service (Standard: standard) und
schränkt export auf ein Profil ein.
Teile für export und import: profiles, rules, lists, devices, users, settings, admin.
```
<!-- ctl:end -->

Beispiele:

```sh
export OSTRICH_TOKEN=<api_token> OSTRICH_URL=http://127.0.0.1:8080
ostrich ctl status
ostrich ctl deny ads.example.com
ostrich ctl allow shop.example.com
ostrich ctl rules
ostrich ctl list-add hagezi https://example.org/liste.txt
ostrich ctl log 20
ostrich ctl profiles
ostrich ctl profile-add Kinder standard
ostrich ctl --profile kinder deny tiktok.com
ostrich ctl category werbung an --profile kinder
ostrich ctl device-profile tablet kinder
OSTRICH_NEW_PASSWORD=… ostrich ctl user-add anna
ostrich ctl --json stats 7
```

Im Container: `docker compose exec -e OSTRICH_TOKEN=... ostrich ostrich ctl rules`.

## Monitoring

- `GET /healthz` auf dem DoH-Port: 200 `ok`, oder 503 `upstream down`, solange alle Upstreams nach Fehlern zurückgestellt sind. Die Abfrage selbst testet keinen Upstream. Auf dem Admin-Port meldet `/healthz` nur, ob der Prozess antwortet. Für die externe Überwachung zusätzlich eine DNS-Anfrage mit erwarteter Antwort prüfen.
- `GET /metrics` auf dem Admin-Port im Prometheus-Format, nur mit `metrics_token` als Bearer (sonst 404). Enthält Tageszähler (Anfragen, Blocks, Cache-Treffer, Upstream-Fehler, veraltet gelieferte, vorab erneuerte, Fehler im Hintergrund) und die Einträge je Liste, dazu Live-Werte: `ostrich_queries_per_minute`, `ostrich_active_devices`, `ostrich_devices`, `ostrich_active_users` (aktiv = Anfrage in den letzten 5 Minuten).
- `GET /live.json` auf dem Admin-Port: globale Live-Zahlen als JSON für den Uptime-Kuma-Monitor „HTTP(s) - Json Query“, gleiches `metrics_token` als Bearer (sonst 404). Nur Zahlen: `queries_per_min`, `active_devices`, `devices_total`, `active_users`, `users_total`, `queries_24h`, `blocked_24h`, `block_rate_pct`. Kuma-Abfrage zum Beispiel `active_devices > 0` mit erwartetem Wert `true`. Fertige Angaben stehen auf der Seite „Überwachung“.
- `ostrich_response_duration_seconds` zeigt die heutigen Antwortzeiten getrennt nach `source="cache"` und `source="upstream"`. Die Eimer sind kumulativ, der letzte (`+Inf`) entspricht `_count`. Die Statistik speichert keine exakte Summe, deshalb fehlt `_sum`. Tageswechsel gemäß `timezone`.
- Die Statistik-Seite zeigt Upstream-Zustand und Antwortzeiten.

## Upstream

Einstellungen → „Upstream“ (zwei Zeilen, Upstream und Ausweichziel, je mit Zustand und letzter Antwortzeit): Voreinstellung (Quad9, Cloudflare Security, Cloudflare, NextDNS) oder eigene `https://`-DoH-Adresse, dazu ein Ausweichziel. Vor dem Speichern geht eine Testanfrage an jede Adresse. Die Änderung gilt sofort. Mit Ausweichziel wartet Ostrich je Ziel bis zu 2 s auf die HTTP-Header, sonst bis zu 5 s. Nach einem Fehler kommt das Ziel für 30 s erst nach den gesunden Zielen an die Reihe. Sind alle zurückgestellt, probiert Ostrich weiterhin alle der Reihe nach. Nur die jeweils angefragten Upstreams sehen den Namen.

