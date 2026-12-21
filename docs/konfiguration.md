# Konfiguration

Alle Optionen stehen kommentiert in `deploy/ostrich.example.toml`. Werte, die du in der Oberfläche änderst (Block-Antwort, Log, Karte, Upstream, Regeln, Listen, Passwort), landen in der Datenbank `data/ostrich.db` und übersteuern die Config. Die Werte `lists`, `allow`, `deny` der Config gelten nur beim allerersten Start.

**Profile:** Regeln, Listen, Kategorien, Dienste, Sicherheit, Sichere Suche und die Zuordnung zu Zeitplänen stehen in `ostrich.db` je Profil, jedes Gerät verweist mit `profile` auf eins. Das Profil `standard` gibt es immer. Log, Karte, Passwort und Zeitpläne selbst (die Fenster) sind global. Der Upstream des Servers (Einstellungen) ist die Vorgabe, jedes Profil kann einen eigenen wählen (`upstream`, siehe [Mehrere Nutzer](#mehrere-nutzer)). Ältere `state.toml`-Dateien mit `rules`, `lists`, `categories` usw. auf oberster Ebene werden beim Laden ins Profil „Standard“ übernommen.

| Option | Standard | Bedeutung |
|---|---|---|
| `listen` | `0.0.0.0:8443` | DoH-Listener (HTTPS, mit `tls_cert`/`acme_domain`, sonst Klartext) |
| `tls_cert`, `tls_key` | – | eigenes Zertifikat (PEM) |
| `acme_domain`, `acme_email`, `acme_directory` | – | Let's Encrypt per DNS-01 (Wildcard), `staging` zum Testen; Token in `CLOUDFLARE_API_TOKEN` |
| `dot_listen`, `dot_domain` | aus | DoT (Port 853), Hostname `<gerät>--<schlüssel>.<dot_domain>`, braucht Wildcard-Zertifikat |
| `doq_listen` | aus | DoQ (RFC 9250, UDP, üblich `0.0.0.0:853`), gleiche Hostnamen wie DoT (`dot_domain`, Wildcard-Zertifikat), braucht TLS. Ohne Eintrag ist DoQ aus |
| `dns_listen`, `dns_allow` | aus | klassisches DNS, nur für die erlaubten Netze (Standard Loopback und private Netze) |
| `trusted_proxies` | Loopback, private Netze | Reverse-Proxys, deren `X-Forwarded-For` für die Client-Adresse gilt |
| `upstream` | Quad9 (DoH) | erster Upstream: `https://…` (DoH) oder `dns://host:port` (Klartext-DNS an einen lokalen Resolver wie Unbound) |
| `upstream_fallback` | leer | Ausweich-Upstreams der Reihe nach, wenn der erste ausfällt |
| `data_dir` | `/data` | Zustand, Listen, Log, Statistik, Cache |
| `lists`, `list_update_hours` | leer, 24 | Blocklisten (URL oder Pfad), Update-Intervall |
| `allow`, `deny` | leer | Start-Regeln (nur beim ersten Start) |
| `cache_size` | 4096 | Einträge im Antwort-Cache (0 = aus) |
| `serve_stale_hours` | 24 | abgelaufene Antworten so lange noch liefern (0 = aus) |
| `shadow_upstream` | `dns://127.0.0.1:5335` | lokaler Resolver (Unbound), der vorgewärmt und mit dem aktiven Upstream verglichen wird; leer = aus. Ostrich empfiehlt nur, schaltet nie selbst um |
| `update_check` | an | alle 6 Std. bei GitHub nach einer neuen Version fragen (auch auf der Meldungsseite abschaltbar, erreichbar über die Glocke) |
| `preheat_top` | 500 | nach dem Start so viele der meistgefragten Domains vorab auflösen (0 = aus) |
| `prefetch_max` | 4 | gleichzeitige Erneuerungen im Hintergrund (0 = aus) |
| `rebinding_protection`, `local_zones` | an, lokale Zonen | private Adressen für öffentliche Namen verwerfen, Ausnahmen |
| `rate_limit_ip`, `rate_limit_device` | 100, 100 | Anfragen pro Sekunde je Client-Adresse bzw. je Gerät (kurz bis das Doppelte); darüber antwortet Ostrich mit REFUSED. 0 = aus |
| `admin_listen`, `admin_user` | `127.0.0.1:8080`, `admin` | Admin-Oberfläche mit Passwort-Login (mehrere Adressen möglich) |
| `api_token` | leer = aus | Bearer-Token der REST-API, mindestens 32 Zeichen |
| `metrics_token` | leer = aus | Bearer-Token für `/metrics` und `/live.json` |
| `timezone` | `TZ` oder UTC | Zeitzone für Log und Statistik, z. B. `Europe/Berlin` |
| `log_mode`, `log_retention_days`, `log_ring` | `alles`, 7, 2000 | Umfang (`aus`/`geblockt`/`alles`), Aufbewahrung, RAM-Puffer |
| `public_host`, `public_port` | – / automatisch | Hostname und Port der angezeigten DoH-Adresse. Automatisch: der Port von `listen` nur bei `0.0.0.0`/`::`, sonst 443 (hinter einem Reverse-Proxy). Mit `public_port` festlegen. |
| `services_db`, `services_url` | an, GitHub | Dienste-Datenbank im Log (Firmendaten laden) und eigene Quelle dafür, siehe [Dienste im Log](#dienste-im-log-und-ki-einordnung) |
| `ai_enabled`, `ai_url`, `ai_model`, `ai_key` | aus, OpenRouter, –, – | KI-Einordnung unbekannter Domains: Endpunkt, Modell, Schlüssel (sonst `OSTRICH_AI_KEY`) |
| `ai_daily_tokens`, `ai_daily_requests`, `ai_batch`, `ai_min_hits` | 20000, 40, 30, 3 | Tagesbudget in Token und Anfragen, Domains je Anfrage, nötige Häufigkeit im Log |
| `map_enabled`, `map_db_url`, `public_host`, `server_lat`, `server_lon`, `server_name` | aus | Karte |

Umgebungsvariablen: `CLOUDFLARE_API_TOKEN`, `OSTRICH_ADMIN_PASSWORD` (sonst wird beim ersten Start ein Passwort erzeugt und in `data/erststart-passwort.txt` (nur für den Besitzer lesbar) geschrieben, nicht ins Log; die Datei verschwindet beim Ändern des Passworts), `TZ`.


## Admin-Oberfläche

- Lokal: `http://127.0.0.1:8080` mit Passwort-Login, Sperre je Adresse nach 5 Fehlversuchen (15 Minuten), Secure-Cookie hinter HTTPS-Proxy.
- Reiter mit zweiter Leiste: Start (Zustand, Zahlen von heute, Geräte, Hinweise, Schnellaktionen; hier landest du nach dem Login), Log (mit Detailansicht und Live-Schalter; gleiche Anfragen derselben Domain und desselben Geräts innerhalb von 2 Minuten stehen als eine Zeile mit Zähler), Statistik (die Weltkarte steht, wenn sie aktiv ist, auf der Startseite), Filter (Regeln, Listen, Sicherheit, Profile), Geräte. Einstellungen (Allgemein, Nutzer, SSO, Sicherung) liegen im Nutzer-Menü oben rechts (Name und Foto; im Menü stehen Anmeldename, Rolle und „Abmelden“). Die Glocke im Kopf zeigt Meldungen. Im Log hat jede Zeile „Erlauben“ oder „Blocken“, und ein Block nennt seine Quelle.


## Dienste im Log und KI-Einordnung

Das Log nennt zu vielen Domains **Dienst, Firma und Zweck** („Apple · iCloud Privatrelais“, „Sentry · Fehlerberichte“) statt nur den Hostnamen. Die Anzeige ändert keinen Filter. Die Reihenfolge der Quellen, die erste mit Treffer gewinnt, gesucht wird nach Suffix (`bag.itunes.apple.com`, dann `itunes.apple.com`, dann `apple.com`):

1. **Eigene Beschriftungen** (rund 140, im Binary, Quelle `src/services/labels.tsv`). Sie nennen auch den Zweck.
2. **Firmendaten** aus [AdGuard companiesdb](https://github.com/AdguardTeam/companiesdb) (CC BY-SA 4.0). Ostrich lädt `trackers.json` und `companies.json` zur Laufzeit nach `data/services/` (höchstens alle 7 Tage), sie liegen nicht im Repository und werden nicht mit eigenen Daten vermischt. Sie liefern die Firma und eine grobe Kategorie (Werbung, Webanalyse, Telemetrie …). Abschalten mit `services_db = false`, eigene Quelle mit `services_url` (Ordner mit beiden Dateien).
3. **KI-Einordnung** (optional, siehe unten), im Log mit „(KI)“ markiert.

In den Einstellungen steht, wie viele Einträge geladen sind. Die Detailseite einer Anfrage nennt die Quelle der Einordnung.

### KI-Einordnung

Für Domains, die keine Quelle kennt, kann Ostrich eine KI fragen. Sie ist **aus**, bis `ai_enabled = true` und `ai_model` gesetzt sind.

```toml
ai_enabled = true
ai_url = "https://openrouter.ai/api/v1"   # oder ein lokales Ollama: "http://192.168.1.20:11434/v1"
ai_model = "<Modellname beim Anbieter>"
# ai_key = "..."                          # oder die Umgebungsvariable OSTRICH_AI_KEY
ai_daily_tokens = 20000
ai_daily_requests = 40
```

- **Endpunkt:** jeder OpenAI-kompatible `…/chat/completions`. OpenRouter und Ollama (`/v1`) sind gleich zu bedienen, für Ollama ist kein Schlüssel nötig. Ollama gehört auf einen Rechner mit genug Arbeitsspeicher, nicht auf den DNS-Server.
- **Was gesendet wird:** nur registrierbare Domains (`signal.org`), nie Gerät, Zeit, Nutzer, IP oder Subdomain. Nicht gesendet werden lokale Namen, die eigene Domain (`public_host`) und Domains von Geräten, deren Log du nicht sehen darfst. **Jede gesendete Domain sieht der Anbieter.** Bei einem fremden Anbieter ist das ein Stück Surfverlauf, bei eigenem Ollama bleibt alles bei dir.
- **Wann:** im Hintergrund, nie im DNS-Pfad. Eine Domain wird gefragt, wenn sie mindestens `ai_min_hits` Mal im Log steht und keine Quelle sie kennt. Das Ergebnis wird gespeichert (`data/services/ai.db`), auch „unbekannt“ (nach 30 Tagen neue Frage).
- **Die KI sperrt nie.** Ihre Antwort ist ein Etikett mit „(KI)“, kein Filter. Unsichere Antworten („ich rate“) werden verworfen.
- **Token im Griff:** `ai_batch` Domains je Anfrage teilen sich eine kurze Anweisung (rund 40 bis 50 Token je Domain). Das Tagesbudget (`ai_daily_tokens`, `ai_daily_requests`, Tag nach UTC) wird aus der `usage`-Angabe der Antwort gebucht, ist es verbraucht, ruht die KI bis zum nächsten Tag. Fehler (zum Beispiel 429) pausieren erst 1 Minute, dann 10, dann 1 Stunde. Die Einstellungen zeigen Token heute und im Monat, Anfragen, Fehler, Warteschlange und den letzten Fehler.
- **Einrichten in der Oberfläche:** Einstellungen → „KI“ ist in Abschnitte gegliedert: Schalter, Verbindung (Endpunkt, Modell, Schlüssel), Limits und Budgets, Verbrauch und Budget je Nutzer. Diese Werte gelten vor der `ostrich.toml`; die Schlüssel `ai_*` dort sind nur noch Vorgaben. Der Schlüssel wird nach dem Speichern nie wieder angezeigt (nur „gesetzt ••••1234“), lässt sich ersetzen oder löschen und liegt in `data/services/ai-settings.json` mit Rechten 0600. Er ist **nicht verschlüsselt** (wie das SSO-Secret), wer das Datenverzeichnis lesen kann, kann ihn lesen. `OSTRICH_AI_KEY` aus der `.env` hat Vorrang vor dem Schlüssel aus der Oberfläche.
- **Modell und Endpunkt:** Mit einem OpenRouter-Schlüssel (`sk-or-…`) ist der Endpunkt automatisch OpenRouter, ein eigener Endpunkt (zum Beispiel Ollama) steht unter „Eigener Endpunkt“ und gewinnt. Das Modell wählst du aus einer Liste, die Ostrich vom Anbieter lädt (`GET …/models`, bei OpenRouter ohne Schlüssel möglich), mit Preis je 1 Mio. Token. „Empfohlen“ sind günstige Modelle bekannter Familien mit genug Kontext, ohne Vorschau- und Denkmodelle. Das ist eine Faustregel nach Preis und Name, keine Qualitätsmessung. Kostenlose Modelle gelten bei OpenRouter nur mit strengem Tageslimit. Ohne Liste (zum Beispiel Anbieter ohne `/models`) bleibt ein Textfeld.
- **Schlüssel testen:** Auf der Seite „KI“ prüft „Schlüssel testen“ den Schlüssel beim Anbieter (OpenRouter: `GET /key`, zeigt Name, Verbrauch und Restguthaben; sonst die Modellliste). HTTP 401 heißt: Der Schlüssel ist ungültig, widerrufen oder gehört zu keinem Konto, das liegt dann nicht an Ostrich. Beim Einfügen entfernt Ostrich Leerraum, Anführungszeichen, `Bearer ` und `OSTRICH_AI_KEY=`.
- **Kosten und Budgets:** OpenRouter meldet die Kosten je Antwort (`usage.cost`, in **US-Dollar**; kostenlose Modelle und Ollama: $0). Ostrich zählt sie mit und zeigt Kosten heute und im Monat in den Einstellungen und in der Statistik (Admin: Summe und je Nutzer, Nutzer: nur den eigenen Verbrauch). Ein **Monatsbudget gesamt** und ein **Budget je Nutzer** (Vorgabe, je Nutzer überschreibbar) stoppen neue Anfragen, sobald es aufgebraucht ist (Kalendermonat nach UTC). Die Kosten gehen an den Nutzer, dessen Geräte die meisten Anfragen zur Domain stellen; bei mehreren Domains in einer Anfrage werden Token und Kosten gleichmäßig verteilt. Ist das Budget eines Nutzers leer, werden seine neuen unbekannten Domains nicht mehr eingeordnet, bereits vorhandene Einordnungen sieht er weiter. Ein Budget wird erst nach einer Anfrage geprüft und kann um eine Anfrage überschritten werden. Der Admin hat nur das Gesamtbudget, außer du trägst ihm ein eigenes ein.
- **Not-Aus:** Auf der Seite „KI“ stoppt „Pausieren (Not-Aus)“ sofort alle Aufrufe (Datei `data/services/ai.off`, bleibt nach einem Neustart). „KI-Einordnungen löschen“ (ebenfalls dort) leert die gespeicherten Etiketten.

## Zweiter Node

Ein zweiter Ostrich (z. B. auf einem anderen Server) übernimmt die Einstellungen des ersten und springt ein, wenn der erste ausfällt:

```toml
sync_from = "https://dns.example.org"   # Haupt-Node
sync_token = "<api_token des Haupt-Nodes>"
sync_interval_secs = 60
```

Der Folge-Node übernimmt Profile, Geräte (Schlüssel), Regeln, Listen, Zeitpläne, Upstream und den Pfad-Schlüssel. Er behält sein eigenes Admin-Passwort, seine Statistik, sein Log und seinen Cache. Änderungen am Folge-Node werden beim nächsten Abgleich überschrieben, ändere also nur am Haupt-Node. Log-Modus, Aufbewahrung und Blockantwort gelten nach einem Neustart des Folge-Nodes. Für die Clients trägst du beide Adressen als DNS-Server ein (DoT: zwei Hosts, DoH: je Gerät nur eine URL, hier hilft ein DNS-Name mit zwei Adressen).

## Profilvorlagen

Beim Anlegen eines Profils (Filter › Profile, API, `ostrich ctl profile-add <name> vorlage:<id>`) wählst du eine Vorlage, eine Kopie oder ein leeres Profil. Die Vorlagen benutzen nur vorhandene Bausteine:

| Vorlage | Inhalt |
|---|---|
| `werbung` Nur Werbung | Kategorie Werbung und Tracker |
| `standard` Standard | Werbung, Schadsoftware, Rebinding-Schutz |
| `streng` Streng (Sicherheit) | Werbung, Schadsoftware, neue Domains (7 Tage), DynDNS, Schadsoftware-Hoster, Missbrauchs-Endungen, Mining; Tunnel- und IPFS-Dienste gesperrt; Rebinding-Schutz |
| `kind` Kind | Werbung, Schadsoftware, Erwachsenes, Glücksspiel, Tunnel-Dienste; Sichere Suche an, YouTube streng; als Kinderprofil (nur der Admin ändert es) |
| `fokus` Fokus (Arbeit) | Werbung, Schadsoftware; TikTok, Instagram, Facebook, Snapchat, X, Reddit, Twitch, Discord, Roblox und Netflix Mo bis Fr 8 bis 17 Uhr gesperrt. Legt den Zeitplan „Arbeitszeit“ an, falls es ihn nicht gibt |

Eine Vorlage ist nur ein Startpunkt: Danach ändert sich das Profil unabhängig davon. Nutzer sehen alle Vorlagen außer „Fokus“, weil Zeitpläne dem Admin gehören, und ein Kinderprofil legt nur der Admin an.

## Sicherung: Export und Import

Einstellungen › Sicherung (nur Admin), `GET /api/v1/export`, `POST /api/v1/import` und `ostrich ctl export` / `ostrich ctl import <datei>`. Gedacht zum Umzug auf einen neuen Server und zum Übertragen einzelner Teile.

Eine Exportdatei ist JSON mit diesen wählbaren Teilen:

| Teil | Inhalt |
|---|---|
| `profiles` | Profile mit Regeln, Listen, Kategorien, Diensten, Sicherer Suche, Zeitplänen (die Zeitpläne kommen mit) |
| `rules`, `lists` | nur Regeln oder nur eigene Listen der Profile |
| `devices` | Geräte mit dem Hash des Geräteschlüssels und dem Pfad-Schlüssel. Handys laufen nach dem Umzug weiter, ohne neu angemeldet zu werden |
| `users` | Nutzer mit Passwort-Hash |
| `settings` | Upstream und Ausweichziele, Block-Antwort, Log, Karte, Update-Prüfung, SSO-Einstellungen (ohne Secret) |
| `admin` | Admin-Passwort-Hash, nur auf Wunsch |

Ohne Auswahl exportiert Ostrich alles außer `admin`. Ein einzelnes Profil exportierst du mit „Profil“ (`--profile`, `profile=`).

**Vertraulich:** Die Datei enthält Hashes von Geräteschlüsseln und Passwörtern. Behandle sie wie ein Passwort. Nie enthalten sind `.env`, `OSTRICH_OIDC_SECRET`, `data/secrets.toml`, API-Token, Cloudflare-Token, Log, Statistik und Cache. Die musst du auf dem neuen Server selbst setzen.

Import: Ostrich prüft die Datei (Kennungen, Adressen, bekannte Kategorien und Dienste, Hashes, Grenzen), zeigt eine Vorschau mit allem, was neu ist, sich ändert oder verworfen wird, und übernimmt erst auf Knopfdruck (`--apply`, `apply=1`). Vor dem Übernehmen liegt der alte Stand unter `data/backup/state-<Zeit>.toml` (die letzten 10 bleiben). Profile, Geräte, Nutzer und Zeitpläne mit gleicher Kennung werden ersetzt, alles andere bleibt. `rules` und `lists` fügen nur hinzu. Zurück geht es, indem du Ostrich beendest, `ostrich state-import data/ data/backup/state-<Zeit>.toml` ausführst und neu startest.

Umzug auf einen neuen Server: neuen Ostrich aufsetzen (`ostrich.toml`, `.env`, Zertifikat), dort alles außer `admin` importieren (das Admin-Passwort aus der Erstanmeldung bleibt), `OSTRICH_OIDC_SECRET` setzen, DNS-Eintrag umstellen.

## Mehrere Nutzer

Unter „Nutzer“ (nur Admin) legst du Nutzer mit Name und Passwort (mindestens 10 Zeichen) an. Jeder Nutzer bekommt ein eigenes Profil mit den Listen und Kategorien des Standard-Profils, aber ohne deine persönlichen Regeln.

- **Admin ist eine Rolle.** Wer per SSO als Admin kommt, hat wie jeder Nutzer ein eigenes Konto (an die `sub` gebunden) mit eigenem Profil, und seine Geräte bekommen die gleichen getrennten Namen. Er sieht zusätzlich alles. Das eingebaute Passwort-Konto `admin` bleibt der Notzugang und gehört niemandem.
- Ein Nutzer sieht und ändert nur seine Profile und deren Geräte. Statistik und Karte sehen Nutzer auch, aber nur mit den Zahlen und Anfragen ihrer eigenen Geräte (Statistik: Anfragen, Blocks, Ersparnis, Geräteranking; Karte: nur eigene Anfragen und Geräte-Standorte, beim Server nur der Standort, keine Technik). Die Karte steht bei aktivem Modul auch auf der Startseite. Server-Einstellungen, der Upstream des Servers, Zeitpläne (nur lesbar) und das Neuladen der Listen bleiben dem Admin.
- **Eigener Upstream je Profil.** Auf der Profilseite wählt jeder Nutzer für seine Profile einen Upstream aus der festen Liste des Servers (Quad9, Cloudflare Security, Cloudflare, NextDNS, Unbound). Freie Adressen gibt es hier nicht, sonst könnte jeder den Server beliebige Ziele abfragen lassen. „Vorgabe des Servers“ ist der Standard. Jedes Profil hat zusätzlich einen eigenen Fallback aus derselben Liste. Fällt der gewählte Upstream aus, fragt Ostrich zuerst den Fallback des Profils und danach die Liste des Servers (Upstream und Ausweichziele aus den Einstellungen). Ohne eigenen Upstream gilt der Server zuerst und der eigene Fallback danach. Ausgefallene Einträge werden 30 Sekunden übersprungen. Die Profilseite zeigt die ganze Kette im Klartext. Unbound gibt es nur, wenn der Sidecar läuft. Ostrich empfiehlt es je Profil, sobald es von dessen eigenem Verkehr genug gelernt hat (siehe [Eigener Resolver](betrieb.md#eigener-resolver-unbound)). Der Cache ist weiter gemeinsam, aber nach Upstream getrennt: Wer Unbound wählt, teilt keine Einträge mit Quad9-Profilen. Das kostet keinen zusätzlichen Speicher (die Obergrenze `cache_size` gilt für alle zusammen), nur Treffer, wenn viele verschiedene Upstreams im Einsatz sind. Gesichert und vorgewärmt wird nur der Cache des Server-Upstreams.
- Die Glocke (Meldungen) gibt es auch für Nutzer: Sie zeigt Störungen des Servers ohne Technik (zum Beispiel „Kein Upstream erreichbar“) und Hinweise zu den eigenen Geräten (noch nicht eingerichtet, über 7 Tage still). Updates, Umschaltvorschläge und das Ausblenden bleiben beim Admin. Diese Meldungen verschwinden von selbst, sobald die Ursache weg ist.
- **Einrichtungslink:** Zu jedem frisch angelegten oder neu angemeldeten Gerät zeigt die Geräteseite einen Link `/e/<token>`. Er funktioniert ohne Login, gilt 7 Tage und zeigt nur die Anleitung für dieses Gerät, passend zum System (iPhone/Mac: Profil, Android: Hostname, Windows: PowerShell, Linux: systemd-resolved). Der Link enthält den Geräteschlüssel (verschlüsselt, mit `data/setuplink.key` des Servers), behandle ihn wie ein Passwort. Neu Anmelden oder Löschen des Geräts macht ihn ungültig. Den Serverschlüssel löschen entwertet alle Links.
- **Gerätenamen gelten pro Nutzer.** Zwei Nutzer können beide ein Gerät „handy“ nennen, ohne voneinander zu wissen. Intern bekommt jedes Gerät eines Nutzers eine zufällige Kennung (12 Zeichen), die in Adresse, Log und Statistik steht. Der gewählte Name ist nur das Anzeige-Label (`label` in `state.toml` und in der API unter `/api/v1/devices`). Geräte des Admins und ältere Geräte behalten ihren Namen als Kennung. Bestehende Adressen, Profile und QR-Codes bleiben gültig, weil das Gerät am Schlüssel erkannt wird.
- Das Log eines Nutzers ist für den Admin standardmäßig nicht lesbar (nur Zähler). Der Nutzer kann es unter „Konto“ freigeben.
- **Kinderprofil** (Haken beim Anlegen): nur der Admin ändert es, und der Admin sieht sein Log immer.
- Löscht der Admin einen Nutzer, gehen dessen Profile und Geräte an den Admin über.
- Die REST-API (`api_token`) gehört dem Admin und sieht alle Profile.
- Die Statistik (Top-Domains) fasst alle Nutzer zusammen. Wer Domains einzelner Nutzer vor dem Admin verbergen will, muss `log_mode` auf „nur geblockt“ oder „aus“ stellen.

## Anmeldung per SSO (OIDC)

Zusätzlich zum Passwort, zum Beispiel mit Authentik, Keycloak, Authelia, Zitadel, Microsoft Entra ID, Google oder Pocket ID. Auf der Anmeldeseite erscheint „Mit SSO anmelden“. Das Passwort bleibt gültig, auch wenn der Anmeldeserver ausfällt.

**Am einfachsten in der Oberfläche:** Einstellungen → SSO. Dort stehen die Rücksprung-Adresse zum Kopieren, die Eingabefelder, ein Verbindungstest und eine Schritt-für-Schritt-Anleitung je Anbieter. Werte von dort gelten statt der Konfigurationsdatei. Alternativ in `ostrich.toml`:

```toml
oidc_issuer       = "https://auth.example.com/application/o/ostrich/"   # Aussteller (Discovery)
oidc_client_id    = "…"
oidc_admin_group  = "ostrich-admin"   # Mitglieder werden Admin
oidc_user_group   = "ostrich-user"    # Mitglieder werden normale Nutzer (eigenes Profil wie beim Anlegen durch den Admin)
oidc_groups_claim = "groups"          # Feld mit den Gruppen im ID-Token
# Foto: Claim "picture" aus dem ID-Token (nur https). Ostrich lädt es beim Login selbst und zeigt es oben rechts in Graustufen.
oidc_scopes       = "openid profile email"
oidc_redirect_url = ""                # nur nötig, wenn die Rücksprung-Adresse von https://<Host>/login/oidc/callback abweicht
```

Das Client-Secret steht **nie** in `ostrich.toml` oder `ostrich.db`. Es gibt zwei Wege. Ohne Secret bleibt SSO aus.

- **Umgebung (hat Vorrang):** bei Compose in `deploy/.env`: `OSTRICH_OIDC_SECRET=…`. Die Seite zeigt dann „aus .env, hier nicht änderbar“.
- **Oberfläche:** Einstellungen → SSO → Client-Secret. Das Feld ist nur zum Schreiben da, das Secret wird nie wieder angezeigt, nur „Gesetzt ✓“. Du kannst es ersetzen oder löschen. Es liegt getrennt in `data/secrets.toml` (Rechte 0600, nur der Ostrich-Nutzer), nicht im Export, nicht im Log und nicht in API-Antworten. Nur Admins können es setzen.

- Wer in keiner der beiden Gruppen steht, kommt nicht herein. Steht jemand in beiden, wird er Admin. Für Anbieter ohne Gruppen (Google) gibt es in der Oberfläche die „Admin-E-Mail“: Wer sich mit dieser bestätigten Adresse anmeldet, wird Admin.
- Normale Nutzer werden beim ersten Login angelegt. Die Kennung kommt aus `preferred_username` (nur a-z, 0-9 und „-“). Eine Kennung, die ein Passwort-Nutzer schon hat, wird nicht übernommen, damit niemand ein bestehendes Konto übernehmen kann. Die Anmeldung wird danach an die ID des Anmeldeservers (`sub`) gebunden.
- Ostrich prüft Signatur (RS256 oder HS256), Aussteller, Zielgruppe, Ablauf und Nonce und nutzt PKCE. Eine Anmeldung gilt nur im Browser, der sie begonnen hat. Fehlversuche zählen für die Login-Sperre. Die Adresse des Anmeldeservers muss `https://` sein.
- Die DNS-Anfragen der Geräte laufen weiter über den Geräteschlüssel in der Adresse. Handys können für DNS kein SSO.

### Optionale Angaben im ID-Token

Fehlt ein Wert, gilt, was in Ostrich eingestellt ist. Die Werte werden bei jedem Login übernommen, außer dem Startprofil.

| Feld | Wirkung |
|---|---|
| `name`, `email` | Anzeige unter „Nutzer“ |
| `ostrich_profile` | Name oder Kennung eines Profils des Admins als Vorlage für das erste Profil des Nutzers. Persönliche Regeln, Dienste und Zeitpläne gehen nicht mit. |
| `ostrich_max_profiles`, `ostrich_max_devices` | Grenzen für diesen Nutzer (1 bis 100) statt 5 Profile und 10 Geräte |
| `ostrich_locked` | `true`: seine Profile sind Kinderprofile, nur der Admin ändert sie und sieht ihr Log |
| `ostrich_log` | `true`: der Admin darf sein Log lesen, `false`: nur Zähler |
| `amr` | zweiter Faktor, nötig für „Admin nur mit zweitem Faktor“ |

Zahlen und Ja/Nein dürfen auch als Text kommen (`"25"`, `"true"`), wie es Anbieter bei Attributen oft liefern.

### Passwort-Login abschalten

Läuft SSO bei dir, kannst du unter Einstellungen → SSO den Passwort-Login der Weboberfläche abschalten. Danach zeigt die Anmeldeseite nur noch „Mit SSO anmelden“.

- **Schutz gegen Aussperren:** Abschalten geht nur, wenn SSO eingerichtet ist und du **gerade per SSO angemeldet** bist. Wer per Passwort drin ist, muss sich einmal per SSO anmelden. Außerdem wirkt der Schalter nur, solange SSO läuft: Fehlt das Secret oder die Adresse, gilt das Passwort wieder.
- **Notzugang:** Vom Server selbst (`http://127.0.0.1:8090`, ohne Proxy, also ohne `X-Forwarded-*` und mit Host `localhost` oder `127.0.0.1`) geht das Passwort immer, zum Beispiel über einen SSH-Tunnel.
- **Wieder einschalten:** in der Oberfläche (lokal oder per SSO) oder auf dem Server mit `ostrich ctl password-login on`. Abschalten geht nur in der Oberfläche.
- **Direkt-Weiterleitung:** Ist der Passwort-Login aus, öffnet `/login` über die Domain gar nicht die Ostrich-Seite, sondern leitet gleich (303) zu `/login/oidc` und damit zum Anmeldeserver. Das gilt nicht vom Server selbst (`127.0.0.1`, dort erscheint die normale Seite mit Passwortfeld). Nach dem Abmelden (`/login?stay=1`) und nach einem Fehler erscheint die Seite mit dem Knopf „Mit SSO anmelden“ und „Zurück“, es gibt keine Endlosschleife. Wurde die Weiterleitung in den letzten 60 Sekunden schon einmal gemacht (Cookie `ostrich_sso_try`), erscheint ebenfalls die Seite. Wer die Anmeldeseite sehen will, schaltet die Direkt-Weiterleitung in Einstellungen → SSO aus (Standard: an).
- Das Abschalten beendet alle Passwort-Sitzungen. Nutzer, die nur ein Passwort haben, kommen danach nur noch lokal herein. Die Seite zählt sie vorher auf. Die API mit `api_token` ist nicht betroffen.

### Abmeldung und zweiter Faktor

- **Back-Channel-Logout:** Trage `https://<Host>/login/oidc/backchannel` beim Anmeldeserver ein. Wird dort jemand abgemeldet oder gesperrt, enden seine Sitzungen in Ostrich sofort (sonst nach 12 Stunden). Das Logout-Token wird wie das ID-Token geprüft. Nicht jeder Anbieter kann das, die Anleitungen sagen es dazu.
- **2FA-Pflicht für Admin:** Mit „Admin nur mit zweitem Faktor“ wird nur Admin, wer im Token einen zweiten Faktor meldet (`amr` mit `mfa`, `otp`, `hwk`, `swk` u. ä.). Meldet der Anbieter `amr` nicht, kommt niemand mehr als Admin herein. Das Passwort-Login bleibt als Notzugang.
