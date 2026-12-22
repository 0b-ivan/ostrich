# Änderungsprotokoll

Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionen nach [SemVer](https://semver.org/lang/de/).
Vor 1.0 können sich Konfiguration und Schnittstellen noch ändern.

## [Unveröffentlicht]

## [0.18.4] - 2026-12-22

### Behoben
- Log am Handy: Eine geblockte Zeile mit Grund („Kategorie: Werbung und Tracker“) drückte die Domain in eine schmale Spalte, der Name brach mitten im Wort über vier Zeilen und der Gerätename fehlte. Jetzt steht der Status in einer eigenen Zeile unter Uhrzeit und Gerät, die Domain bricht nur noch, wenn sie nicht passt, und Abfragetypen mit Zähler bleiben zusammen.
- Der Umbruch-Test fand das nicht: Die Domainzelle war ausgenommen und es gab keine geblockte Zeile mit Grund. Jetzt prüft er im Log den schlimmsten Fall (lange Domain, Dienstzeile, langer Grund, drei Typen, Zähler, langer Gerätename) bei 390 und 320 px.

## [0.18.3] - 2026-12-22

### Behoben
- Listen, die Mitglieder eintragen, wurden nur beim Hinzufügen auf öffentliche Adressen geprüft. Ein Name, der erst später auf eine interne Adresse zeigte (DNS-Rebinding), kam bei der nächsten Aktualisierung durch. Jetzt prüft der Verbindungsaufbau selbst, bei jeder Verbindung und für genau die Adressen, mit denen verbunden wird (`PublicOnly`). Solche Listen laden nur über https, nie aus Dateien und nie von privaten Adressen. Listen des Admins, die Kategorien und die Ausnahmelisten bleiben unverändert (auch lokale Dateien und http). Weiterleitungen folgt Ostrich bei Listen nie, ein 3xx-Status gilt als Fehler.

### Geändert
- Über https heißt das Sitzungscookie `__Host-ostrich_session`: Der Browser erzwingt dann `Secure` und `Path=/` und lässt das Cookie von keiner Unterdomäne setzen. Ohne https (lokaler Notzugang über http) bleibt der alte Name `ostrich_session`. Ein noch gültiges altes Cookie wird weiter akzeptiert, das Abmelden beendet beide. Angemeldete Sitzungen laufen über das Update hinweg weiter.

## [0.18.2] - 2026-12-22

### Geändert
- `src/admin.rs` zerlegt: Die rund 1500 Zeilen Adress-Zuordnung (eine einzige Funktion) liegen jetzt nach Themen getrennt in `src/admin/`. Nur Code verschoben, keine Änderung am Verhalten und an den Adressen. Anmeldung, Origin-Prüfung und die Rechteprüfung für Mitglieder bleiben an einer zentralen Stelle vor dem Routing. Der Katalog-Test der Übersetzungen liest jetzt auch Unterordner von `src/`.

## [0.18.1] - 2026-12-22

### Behoben
- Regeln und eigene Listen hatten keine Obergrenze. Ein Mitglied konnte beliebig viele Regeln und Listen anlegen und so Zustand, Speicher und jede Neuberechnung des Filters aufblähen (jede Liste darf bis 256 MB laden). Jetzt gelten höchstens 5000 Regeln und 50 eigene Listen je Profil, für Mitglieder höchstens 5 eigene Listen (Kategorien zählen nicht mit). Dasselbe gilt für „Blocken“ und „24 h testen“ bei Block-Empfehlungen.
- Die Prüfung auf private Adressen (Schutz vor SSRF bei Listen- und Upstream-Adressen von Mitgliedern) kannte `0.0.0.0/8`, Multicast, `192.0.0.0/24`, `198.18.0.0/15` und reservierte Bereiche nicht, und sie erkannte IPv4-Adressen in NAT64 (`64:ff9b::/96`) und 6to4 (`2002::/16`) nicht.

## [0.18.0] - 2026-12-22

### Hinzugefügt
- Block-Empfehlungen mit Hinweis je Kategorie („Was passiert, wenn ich das blocke?“, feste Texte aus der Datenbank, ohne KI) und gespeicherten Erklärungen: „Erklären“ gibt es nur bei eingeschalteter KI und freiem Budget, die Antwort steht danach in der Datenbank für alle. Eine Erklärung läuft nach 90 Tagen ab (14 bei unsicherer KI) oder sofort, wenn sich Firma oder Kategorie ändern. Abgelaufene Erklärungen bleiben sichtbar („veraltet“) und werden nur erneuert, wenn jemand die Meldungen ansieht und die KI benutzt werden darf (höchstens 3 je Ansicht). Der Admin kann mit „Neu erklären“ eine neue anfordern. Neue Adresse: `POST /recs/explain`.
- Listen statt Einzelsperren: Deckt eine Kategorie, die das Profil nicht nutzt, mindestens 3 und mindestens die Hälfte der empfohlenen Domains ab, steht sie oben mit einem Klick zum Einschalten (`POST /recs/list`). Gemessen wird nur an bereits geladenen Kategorien, für eine Empfehlung lädt Ostrich nichts herunter.
- Sperre auf Probe: „24 h testen“ sperrt eine Domain für einen Tag und hebt die Sperre von selbst auf. Unter Meldungen steht die Frage, ob alles lief: dauerhaft blocken oder zurücknehmen, nach Ablauf 7 Tage lang „Doch dauerhaft blocken“ oder „Ausblenden“. Neue Adressen: `POST /recs/trial`, `/recs/trial/keep`, `/recs/trial/undo`, `/recs/trial/drop`.
- Ländersperre pro Profil (Sicherheit, standardmäßig aus): nach Endung (`ru`, `cn`, wirkt sofort) und nach Serverstandort der Antwortadresse (braucht die Standort-Datenbank der Karte). Der Standort wird pro Profil bei jeder Auslieferung geprüft, auch bei Cache-Treffern, der gemeinsame Cache bleibt unverändert. Allow-Regeln gewinnen, im Log steht „Land: RU“ oder „Land: .ru“, bei USA und Irland warnt die Oberfläche. Neue Adresse: `POST /security/geo`.
- Anomalie-Erkennung mit festen Regeln (viele NXDOMAIN, DNS-Tunnel-Muster, Ausreißer gegenüber dem eigenen Normal). Sie blockt nie und meldet nur per Glocke und ntfy (neue Art „Auffälliges DNS-Verhalten“). Die ersten 14 Tage laufen still, danach steht einmal, wie viele Funde es gab. Nutzer sehen nur eigene Geräte, der Admin bei Nutzern ohne Log-Freigabe nur Gerätename und Zähler, keine Domain.

### Wichtig beim Update
- Keine Schema-Änderung. Neue Einstellungen (Sperren auf Probe, Ländersperren, Funde) liegen in den bestehenden Einstellungen und fehlen in älteren Sicherungen einfach.
- Die Anomalie-Erkennung startet beim ersten Lauf nach dem Update und meldet frühestens nach 14 Tagen.
- Erklärungen liegen in `data/services/ai.db` (neue Tabelle `ai_explain`, wird beim Start angelegt).

## [0.17.1] - 2026-12-22

### Geändert
- Release-Ablauf kürzer: Die Tests des Release-Workflows laufen parallel zum Build statt davor (rund 1,5 Minuten weniger bis zum Image `X.Y.Z`), der Docker-Job der CI startet sofort statt nach dem Check. Version und Changelog gehören in den Sammel-PR, ein eigener Release-PR entfällt.

### Behoben
- Block-Empfehlungen schlugen Hauptseiten wie google.com zum Blocken vor, weil die companiesdb sie als Werbung führt. Jetzt fallen alle Domains heraus, deren Firma auch direkt genutzte Dienste betreibt (Google, Meta, Microsoft, Amazon, Yandex …), und eine feste Liste bekannter Hauptseiten samt Länderversionen (google.de, ebay.com, yahoo.com …). Geprüft gegen die ganze Datenbank: 2932 von 5126 Domains bleiben Kandidaten, keine der geprüften Hauptseiten. Neuer Test dafür, auf Wunsch gegen die echte Datenbank (`OSTRICH_COMPANIESDB`).
- Block-Empfehlungen beachten den heutigen Filter des Profils: Was Listen, Kategorien, Dienste, Sicherheit oder Regeln (samt Ausnahmelisten und Zeitplan-Sperren) inzwischen regeln, wird nicht mehr vorgeschlagen, auch wenn es früher im Log durchging. Der Text nennt jetzt, dass „Blocken“ auch alle Subdomains sperrt.
- Block-Empfehlungen am Handy: Die Knöpfe stehen unter dem Eintrag und brechen nicht mehr um, Gerätenamen werden nicht mehr mitten im Wort getrennt.

### Wichtig beim Update
- Keine Schema-Änderung, keine neuen Einstellungen. Bereits abgelehnte Block-Empfehlungen („Behalten“) bleiben abgelehnt.

## [0.17.0] - 2026-12-21

### Hinzugefügt
- Block-Empfehlungen für alle Nutzer: Unter „Meldungen“ (Glocke) schlägt Ostrich je Profil Domains vor, die ein Gerät mindestens 3-mal aufgerufen hat, die durchgelassen wurden und laut Dienste-Datenbank (companiesdb) zu Werbung, Webanalyse, Telemetrie oder App-Analyse gehören, mit Firma, Zweck, Aufrufen und Gerät. „Blocken“ trägt eine Sperre in genau dieses Profil ein, „Behalten“ merkt sich die Ablehnung (eigene Grenze von 500 gemerkten Ablehnungen, die ältesten fallen heraus). Jeder sieht nur Vorschläge für die eigenen Profile aus den eigenen Geräten, Kinderprofile bekommen keine. Neue Adressen: `POST /recs/block`, `POST /recs/keep`. Ohne Log oder ohne Dienste-Datenbank gibt es keine Vorschläge. Die Unbound-Empfehlung je Profil gab es für Nutzer schon, sie bleibt unverändert.
- KI: „Schlüssel testen“ auf der Seite KI fragt bei OpenRouter `GET /key` und zeigt Name, Verbrauch und Restguthaben, bei Ablehnung den Grund des Anbieters (zum Beispiel HTTP 401 „User not found“ = Schlüssel ungültig oder ohne Konto). Bei anderen Anbietern wird die Modellliste mit dem Schlüssel abgefragt.
- Die Schlüsselanzeige nennt bei OpenRouter-Schlüsseln die Vorsilbe (`sk-or-…6a63`) und die Länge, damit ein abgeschnittener oder falscher Schlüssel auffällt.

### Geändert
- KI: „Jetzt einordnen“ (Seite KI) stößt die Einordnung sofort an und hebt die Wartezeit nach Fehlern auf. Das tut auch das Speichern eines neuen Schlüssels oder Endpunkts. Der Hintergrundjob wird dafür geweckt, er wartet nicht mehr bis zum nächsten Durchlauf.
- KI schreibt ins Container-Log (Zeilen mit `ki:`, Fehler mit `WARNUNG ki:`): Status und Grund bei fehlgeschlagenen Anfragen samt Wartezeit, eingeordnete Domains mit Token und Kosten, Ergebnis des Schlüsseltests. Nie der Schlüssel. Suche im Log: `docker compose logs ostrich | grep 'ki:'`.
- KI-Fehler nennen die übliche Ursache: Bei HTTP 401, 402 oder 403 steht dabei „Schlüssel ungültig oder kein Guthaben“ (OpenRouter meldet fehlendes Guthaben teils als 401 „User not found“), bei 429 „zu viele Anfragen oder Tageslimit“.
- Beim Einfügen des Schlüssels fallen Leerraum, Anführungszeichen, `Bearer ` und `OSTRICH_AI_KEY=` weg.

### Behoben
- Profil-Auswahl in der Geräte-Tabelle: kein grauer Tipp-Kasten mehr auf Touch-Geräten, Auswahlliste im Panel-Stil, Fokusrahmen liegt innen statt als Kasten um die Zeile.

### Wichtig beim Update
- Keine Schema-Änderung. Beim Wiederholen eines Fehlers wartet die KI weiter 1, 10, 60 Minuten; „Jetzt einordnen“ und ein neu gespeicherter Schlüssel heben die Wartezeit auf. Fehler und Erfolge der KI stehen im Container-Log (`docker compose logs ostrich | grep 'ki:'`).

## [0.16.0] - 2026-12-21

### Hinzugefügt
- KI: Das Modell wählst du aus einer Liste, die Ostrich vom Anbieter lädt (OpenRouter `GET /models`), mit Preis je 1 Mio. Token und markierten Empfehlungen (günstig, bekannte Familien, genug Kontext). Mit einem OpenRouter-Schlüssel (`sk-or-…`) ist der Endpunkt automatisch OpenRouter, ein eigener Endpunkt steht unter „Eigener Endpunkt“.

### Geändert
- Einstellungen aufgeräumt: „Dienste im Log“ und die KI haben eine eigene Seite (Einstellungen → KI) mit klarer Gliederung: Quellen, Schalter, Verbindung (Endpunkt, Modell, Schlüssel in einem Formular mit „Speichern“ und „Schlüssel löschen“), Limits und Budgets, Verbrauch, Budget je Nutzer. Jeder Abschnitt hat sein eigenes „Speichern“, die Texte sind kürzer. Auf der Seite „Allgemein“ stehen jetzt Passwort, Betrieb, Version und die Lösch-Knöpfe in dieser Reihenfolge am Ende, Abstände einheitlich. Die Adressen der KI-Formulare ändern sich (`/ai/…` statt `/settings/ai/…`), das betrifft nur die Oberfläche.

### Wichtig beim Update
- Keine Schema-Änderung. Die Adressen der KI-Formulare ändern sich (`/ai/…`), gespeicherte Einstellungen und der Schlüssel bleiben erhalten. Die KI-Einstellungen stehen jetzt unter Einstellungen → KI.

## [0.15.0] - 2026-12-21

### Hinzugefügt
- KI per Oberfläche: Einstellungen → „KI einrichten“ mit Schalter (an/aus), Endpunkt, Modell, Token- und Anfragelimit und dem OpenRouter-Schlüssel. Der Schlüssel wird nie wieder angezeigt (nur „gesetzt ••••1234“), lässt sich ersetzen und löschen (Datei `data/services/ai-settings.json`, Rechte 0600, nicht verschlüsselt). Diese Werte gelten vor der `ostrich.toml`, `OSTRICH_AI_KEY` aus der `.env` hat Vorrang.
- KI-Kosten: Ostrich liest die Kosten aus der OpenRouter-Antwort (`usage.cost`, US-Dollar) und zeigt Token und Kosten heute und im Monat in den Einstellungen und in der Statistik (Admin je Nutzer, Nutzer den eigenen Verbrauch). Monatsbudget gesamt und je Nutzer stoppen neue Anfragen. Die Kosten gehen an den Nutzer, dessen Anfragen die Einordnung ausgelöst haben; ist sein Budget leer, werden seine neuen Domains nicht mehr eingeordnet, vorhandene Einordnungen sieht er weiter.
- Profile: Die Seite ist eine kompakte Tabelle (Name, Besitzer, Geräte, Einstellungen, Upstream). Ein Klick öffnet die Detailseite mit Umbenennen, Upstream/Fallback, Einstellungen und Löschen (`/profiles/edit?id=…`, auch für Nutzer mit eigenen Profilen).

### Geändert
- Die Reiterleiste unter „Filter“, die Kopfzeile und die Fußzeile fluchten jetzt mit der Inhaltsbreite statt am Fensterrand zu kleben.
- Die KI läuft jetzt immer als Hintergrundjob und prüft bei jedem Durchlauf, ob sie an ist. Ein Neustart nach dem Einschalten ist nicht nötig (die erste Einordnung kommt nach höchstens etwa einer Minute).
- Code-Scanning (CodeQL) bereinigt: TLS-Fehlermeldungen zum privaten Schlüssel enthalten weder Pfad noch Inhalt (fester Text), die OIDC-Tests nutzen zufällige statt fest eingetragener HMAC-Geheimnisse. Kein Verhaltensunterschied im Betrieb, außer dass das Log bei einem fehlerhaften Schlüssel keinen Pfad mehr nennt.

### Wichtig beim Update
- Keine Schema-Änderung. Neue Datei `data/services/ai-settings.json` (Rechte 0600, enthält den KI-Schlüssel, nicht verschlüsselt) und neue Tabelle `ai_cost` in `data/services/ai.db`, beides entsteht von selbst. Kosten sind in US-Dollar. Die KI braucht keinen Neustart mehr zum Ein- und Ausschalten.

## [0.14.0] - 2026-12-21

### Hinzugefügt
- Dienste im Log: Unter dem Domainnamen steht jetzt „Dienst · Firma · Zweck“ (zum Beispiel „Sentry · Fehlerberichte“ oder „ChatGPT · OpenAI · Dateien in ChatGPT“), die Detailseite einer Anfrage nennt zusätzlich die Quelle. Die Anzeige ändert keinen Filter. Quellen: rund 140 eigene Beschriftungen (`src/services/labels.tsv`) und die Firmendaten aus AdGuards companiesdb (CC BY-SA 4.0), die Ostrich zur Laufzeit nach `data/services/` lädt, höchstens alle 7 Tage. Abschaltbar mit `services_db = false`, eigene Quelle mit `services_url`. Neue Schlüssel: `services_db`, `services_url`.
- Optionale KI-Einordnung für Domains, die keine Quelle kennt, über jeden OpenAI-kompatiblen Endpunkt (OpenRouter, ein eigenes Ollama). Aus, bis `ai_enabled` und `ai_model` gesetzt sind. Gesendet werden nur registrierbare Domains (`signal.org`), nie Gerät, Zeit, Nutzer oder IP, und nur von Geräten, deren Log der Admin sehen darf. Die KI sperrt nie, ihre Antworten sind im Log mit „(KI)“ markiert, unsichere Antworten werden verworfen. Mengenbegrenzung: Tagesbudget in Token und Anfragen, 30 Domains je Anfrage, wachsende Pause nach Fehlern, Not-Aus in den Einstellungen (bleibt nach einem Neustart), Zähler für Token heute und im Monat. Neue Schlüssel: `ai_enabled`, `ai_url`, `ai_model`, `ai_key` (oder `OSTRICH_AI_KEY`), `ai_daily_tokens`, `ai_daily_requests`, `ai_batch`, `ai_min_hits`.

### Wichtig beim Update
- Keine Schema-Änderung. Neue Dateien unter `data/services/` (AdGuard-Daten, bei eingeschalteter KI `ai.db`). Beim ersten Start lädt Ostrich rund 1,5 MB von GitHub. Wer das nicht will, setzt `services_db = false`.

## [0.13.0] - 2026-12-21

### Hinzugefügt
- Statistik: Oben steht jetzt „Jetzt“ mit Live-Kacheln (Anfragen pro Minute, aktive Geräte, Blockquote der letzten 24 Stunden; beim Admin auch aktive Nutzer), die sich alle 10 Sekunden von selbst auffrischen. Nutzer sehen nur ihre eigenen Geräte samt 24-Stunden-Verlauf, der Admin alle Nutzer und zusätzlich eine Reihe nur für seine Geräte. Die Auswahl ist serverseitig (ein Test prüft, dass ein Nutzer nie fremde Zahlen sieht). Der Verlauf je Nutzer kommt aus neuen Stundenzählern je Gerät, für Zeit vor dem Update ist er leer.
- `GET /live.json`: globale Live-Zahlen für den Uptime-Kuma-Monitor „HTTP(s) - Json Query“ (gleiches `metrics_token`, nur Zahlen). Die Seite „Überwachung“ zeigt die fertigen Angaben zum Kopieren. `/metrics` hat neu `ostrich_queries_per_minute`, `ostrich_active_devices`, `ostrich_devices`, `ostrich_active_users`.
- Karte: Das Server-Feld zeigt Nutzern allgemeine Kenndaten (Upstream erreichbar, Laufzeit, Version, Protokolle, Blocklisten-Einträge) und ihre eigenen Zahlen heute (Anfragen, Geblocktes, Antwortzeit Median und p95), nichts von anderen Nutzern.

### Behoben
- Karte: „1.252 Anfragen · 1.261 geblockt heute“ las sich, als wären mehr Anfragen geblockt als gestellt. Die erste Zahl zählt nur Anfragen mit Standort, geblockte haben keinen. Beschriftet jetzt als „Anfragen mit Standort“ und „geblockt heute (ohne Standort)“.
- Karte, Server-Feld für Nutzer: kein Leerraum und keine Trennlinie mehr über der Überschrift.
- Karte: Die Legende und „Mehr“ standen ohne Abstand in einer Zeile, jetzt untereinander.

### Wichtig beim Update
- Keine Schema-Änderung. Die Statistikdatei bekommt neue Felder (Stundenzähler je Gerät), alte Dateien bleiben lesbar.
- Für den Kuma-Monitor auf `/live.json` muss `metrics_token` in `ostrich.toml` gesetzt sein (mindestens 32 zufällige Zeichen). Ohne Token bleibt der Endpunkt aus (404).

## [0.12.1] - 2026-12-21

### Hinzugefügt
- Update-Hinweis mit Changelog: Die Meldungen-Seite zeigt unter „Neue Version verfügbar“ die Änderungen **aller** Versionen zwischen der installierten und der neuen (neueste aufgeklappt, ältere eingeklappt, mit Link zu GitHub; Überschriften, Listen, `code` und **fett** lesbar gesetzt). Ostrich lädt dafür die letzten 20 Releases von GitHub statt nur des neuesten. Die Benachrichtigung „Neue Version“ nimmt den Changelog der neuesten Version mit: bei ntfy gekürzt (Markdown) mit Klick und Knopf zur Release-Seite, im Webhook vollständig als Feld `changelog` plus `url`.

### Wichtig beim Update
- Keine Schema-Änderung, nichts zu tun. 0.12.0 wurde ohne diesen Punkt veröffentlicht, 0.12.1 enthält ihn.

## [0.12.0] - 2026-12-21

### Hinzugefügt
- DoQ (DNS über QUIC, RFC 9250) auf UDP 853, optional mit `doq_listen` (Beispiel `0.0.0.0:853`), braucht TLS und `dot_domain`. Gerät und Schlüssel stehen wie bei DoT im Servernamen (`<gerät>--<schlüssel>.<dot_domain>`), dasselbe Zertifikat, dieselbe Filterkette, Anfragegrenze und Log; Protokoll „DoQ“ im Log und in der Gerätetabelle. Ein entzogener Schlüssel wirkt auch auf offene Verbindungen. Gegen gefälschte Absender prüft Ostrich die Adresse per QUIC Retry. Ohne `doq_listen` bleibt alles wie bisher.
- Geräteseite: zeigt die DoQ-Adresse (`quic://…`) und sagt ehrlich, dass iOS, Android, Windows und systemd-resolved kein DoQ können (AdGuard-Apps, `dnsproxy`, `kdig +quic`).
- Tests: `doq_mit_echtem_quic_client` (quinn-Client) und `tests/doq.sh` mit `aioquic` als unabhängigem Client, neuer CI-Job „DoQ mit unabhängigem Client“.

### Geändert
- Filter: Die Unterseiten (Regeln, Listen, Sicherheit, Profile) sind jetzt eine abgesetzte Leiste mit Fläche und Rahmen, die aktive Seite ist gefüllt. Bisher sahen sie wie Nebentext aus und gingen unter.
- Meldungen: Die Glocke ist auf der Seite unterstrichen. Die Seite zeigt immer einen Systemstatus (Upstream, Blocklisten, Zertifikat bis wann, Version), den Verlauf der letzten Zustellungen und einen Link zur Einrichtung der Benachrichtigungen.
- Konto löschen: Die Seite prüft selbst, welche Geräte noch fragen (still = seit 5 Minuten keine Anfrage), zeigt sie mit Status und klappt nur die Anleitungen auf, die zur Verbindungsart der noch aktiven Geräte passen (nummerierte Schritte, Rest eingeklappt). „Neu prüfen“ lädt den Stand neu. Fragt noch ein Gerät, steht der Löschknopf hinter „Trotzdem löschen“. Mehrzahl sauber („1 Profil“, „3 Geräte“), auch auf Englisch.


### Behoben
- Das Log nannte bei Listen aus der Config als Quelle „raw.githubusercontent.com 1“ (Host der Adresse plus Nummer). Jetzt steht ein Name aus der Adresse da, bei GitHub „Eigentümer: Datei“ (z. B. „StevenBlack: hosts“). Bestehende Listen mit dem alten erzeugten Namen werden beim Start umbenannt, selbst vergebene Namen bleiben.

### Wichtig beim Update
- Keine Schema-Änderung. Wer DoQ will: `doq_listen` in `ostrich.toml` setzen und **UDP 853 in der Firewall öffnen** (TCP 853 für DoT reicht nicht). Mit `network_mode: host` ist an der Compose-Datei nichts zu ändern.

## [0.11.0] - 2026-12-21

### Hinzugefügt
- Benachrichtigungen (Einstellungen → Überwachung): ntfy (ntfy.sh oder eigener Server, optional Token) und allgemeiner Webhook (JSON, mit `text`/`content` für Slack, Mattermost, Discord). Gemeldet werden Wechsel: Upstream fällt aus oder kommt zurück (Ostrich prüft ihn selbst im Minutentakt), neue Version, Zertifikat läuft in 14/3 Tagen ab, Blockliste nicht geladen, Anfragegrenze greift auffällig (über 1000 verworfen in 5 Minuten). Jede Art einzeln abschaltbar, Testknopf, Verlauf der Zustellungen, Sprache der Meldungen Deutsch/Englisch. Topic, Token und Webhook-Adresse bleiben geheim (nicht in der Sicherung, nie wieder angezeigt). Kein Pushover, nichts kostet Geld.
- Ende-zu-Ende-Check für Uptime Kuma: `GET /dns-query/_check` löst `example.com` über die Upstream-Kette auf (am Cache vorbei, ohne Log und Statistik) und antwortet `200 dns ok <ms> ms` oder `503 dns fail: <Grund>`; Ergebnis 10 Sekunden gemerkt. Die Seite Überwachung zeigt fertige Monitor-Angaben (URL, Schlüsselwort, Intervall, bei DoT der TCP-Port) passend zur Domain. `/healthz` bleibt.

### Behoben
- Workflow „Doku-Bilder“ checkt `main` aus (nicht mehr das nicht mehr vorhandene `staging`) und öffnet den PR nach `main`.

### Wichtig beim Update
- Keine Schema-Änderung, nichts zu tun. Die Einstellungen der Benachrichtigungen stehen als neuer Eintrag in `settings`. Ein Rückweg auf 0.10.x ignoriert sie.

## [0.10.0] - 2026-12-21

### Wichtig beim Update
- **Datenbank-Schema 6** (Spalte `users.lang`): Ostrich legt sie beim Start selbst an. Ein Rückweg auf 0.9.x startet mit dem neueren Schema nicht mehr. Vorher `data/` sichern: `deploy/update.sh 0.10.0` (oder der Update-Knopf) tut das selbst und rollt bei Fehlschlag zurück.

### Hinzugefügt
- Oberfläche auf Deutsch und Englisch. Reihenfolge der Wahl: gespeicherte Sprache des Nutzers, Cookie `ostrich_lang`, `Accept-Language` des Browsers (fehlt er: Deutsch, nur andere Sprachen: Englisch). Umschalter DE/EN im Kopf, auf der Anmeldeseite in der Fußzeile, `POST /lang`; die Wahl wird je Nutzer gespeichert (beim Passwort-Admin in den Einstellungen). Die Textkataloge stecken im Binary (`src/i18n/en.tsv`). `cargo test --lib i18n` meldet fehlende und überzählige Übersetzungen, `tests/ui.py` prüft die englischen Seiten auf deutsche Reste.
- Englische Doku: `README.en.md` und `docs/en/` (Konfiguration, Betrieb, Architektur, Entwicklung), englische Screenshots in `docs/img/en`. Der Docs-Workflow erzeugt beide Bildsätze.
- Anleitung „Die Oberfläche übersetzen“ in `docs/entwicklung.md`.

### Geändert
- `prefers-reduced-motion`: Die Karte stoppt Pulse und Bögen, auch live, wenn die Einstellung während des Betriebs wechselt (bisher nur beim Laden der Seite). Eine CSS-Regel schaltet Animationen, Übergänge und weiches Scrollen überall ab. `tests/ui.py` prüft das.

### Behoben
- Grauer Kasten um die Profil-Auswahl in der Gerätetabelle: Das Auswahlfeld sitzt jetzt flach in der Tabelle und zeigt Rahmen und Hintergrund nur bei Hover und Fokus.

### Grenzen
- Deutsch bleiben: Meldungen der REST-API, die Hilfe von `ostrich ctl`, Konsolen-Logs, Statusmeldungen des Updaters, Fehlertexte des Anmeldeservers, Upstream-Fehlertexte und selbst vergebene Namen. API-Referenz, Messwerte, Roadmap und Changelog gibt es nur auf Deutsch.

## [0.9.0] - 2026-12-21

### Wichtig beim Update
- **Datenbank-Schema 5** (Spalten `profiles.cname_guard`, `profiles.idn_guard`): Ostrich legt sie beim Start selbst an. Ein Rückweg auf 0.8.x startet mit dem neueren Schema nicht mehr. Vorher `data/` sichern: `deploy/update.sh 0.9.0` (oder der Update-Knopf) tut das selbst und rollt bei Fehlschlag zurück.
- Neu und standardmäßig **an**: Anfragegrenze (100 pro Sekunde je Client-Adresse und je Gerät) und IDN-Schutz. Ein Gerät, das normal arbeitet, merkt nichts davon; ein Gerät, das dauerhaft mehr als 100 Anfragen pro Sekunde schickt, bekommt REFUSED.

### Hinzugefügt
- Anfragegrenze je Client-Adresse und je Gerät (`rate_limit_ip`, `rate_limit_device`, Vorgabe 100 pro Sekunde, kurzzeitig bis das Doppelte, 0 = aus). Schützt vor einem geleakten Gerätenamen oder einem kaputten Client, der den Server flutet. Über der Grenze antwortet Ostrich mit REFUSED; ins Log kommt nur jede tausendste verworfene Anfrage (Grund „rate-limit“), damit das Log nicht überläuft. Der Gerätekennung lässt sich wie bisher drehen (Gerät → „Neuer Schlüssel“).
- IDN-Homographen-Schutz: Namen mit `xn--`-Teilen, die Schriften mischen (kyrillisches „а“ in apple.com), nur aus Verwechslungs-Zeichen bestehen oder unsichtbare Zeichen enthalten, werden geblockt (Grund „idn-homograph“). Normale Umlautnamen (bücher.de) und Namen rein in einer Schrift (пример.рф) bleiben frei. Allow-Regeln gewinnen. Schalter je Profil unter „Sicherheit“, API `POST /api/v1/idn`.
- Die bisher fest eingebaute Erkennung von Tracker-Tarnung (CNAME-Kette zeigt auf einen Eintrag der Listen) hat jetzt einen Schalter je Profil unter „Sicherheit“ (Vorgabe an) und eine verständliche Erklärung, API `POST /api/v1/cname`. Wirkt auch bei HTTPS/SVCB-Zielen.

## [0.8.0] - 2026-12-20

### Wichtig beim Update
- **Datenbank-Schema 4** (Spalte `profiles.upstream_fallback`): Ostrich legt sie beim Start selbst an. Ein Rückweg auf 0.7.x startet mit dem neueren Schema nicht mehr. Deshalb vorher `data/` sichern: `deploy/update.sh 0.8.0` (oder der Update-Knopf) tut das selbst und rollt bei Fehlschlag mit der Sicherung zurück.

### Hinzugefügt
- Eigener Fallback je Profil: Neben dem Upstream wählt jedes Profil einen Ausweich-Upstream (gleiche Liste, „Vorgabe des Servers“ möglich). Die Profilseite zeigt die ganze Kette im Klartext, zum Beispiel „Quad9 → Unbound → Server (Cloudflare Security)“. Reihenfolge bei Ausfall: eigener Upstream, eigener Fallback, die Liste des Servers; ohne eigenen Upstream erst der Server, dann der eigene Fallback. Derselbe Upstream als Fallback wird abgelehnt. Datenbank-Schema 4 (Spalte `upstream_fallback`, wird beim Start angelegt).
- Empfehlung „auf Unbound umschalten“ auch je Profil: Ostrich legt Unbound die eigenen meistgefragten Domains eines Profils vor (aus dessen Log der letzten 7 Tage, höchstens 150, mindestens 30) und vergleicht stichprobenweise mit dem Upstream des Profils. Ist Unbound nach mindestens 30 Minuten und 30 Proben zu 98 % antwortbereit und höchstens 1,25 × so langsam + 10 ms, erscheint die Meldung in der Glocke des Nutzers mit dem Knopf „Profil auf Unbound umschalten“ (setzt den Upstream des Profils). Ohne Log gibt es keine Empfehlung. Die Domains stehen nirgends in der Oberfläche. Kinderprofile sind ausgenommen.
- Konto löschen: Nutzer löschen unter Einstellungen → „Konto löschen“ ihr Konto selbst. Vorher zeigt die Seite eine Anleitung, wie man die Geräte abmeldet (iPhone/iPad/Mac: Profil entfernen, Android: Privates DNS aus, Windows, Browser, Linux, Router), weil Geräte sonst ins Leere fragen und kein Internet haben. Zur Bestätigung tippt man den Kontonamen ein. Gelöscht werden Profile mit Listen und Regeln, Geräte samt Schlüsseln und Einrichtungslinks, das Log, die Zähler je Gerät und Profil, das Foto und alle Sitzungen, dann der Nutzer selbst. Die Gesamtzähler der Statistik haben keine Zuordnung und bleiben. Bei SSO bleibt das Konto beim Anmeldeserver, ein neuer Login legt ein neues, leeres Konto an (die Seite sagt es).
- Kinderprofile und ihre Konten löscht nur der Admin, ebenso Admin-Konten. Das letzte Admin-Konto lässt sich nicht löschen, wenn der Passwort-Login abgeschaltet ist.
- Der Admin hat beim Löschen eines Nutzers jetzt zwei Wege: „Alles löschen“ (wie oben) oder „Nur das Konto löschen“ (Profile und Geräte gehen an den Admin, wie bisher).

### Geändert
- Update von Hand mit `deploy/update.sh X.Y.Z`: holt das Image zuerst (fehlt es, bleibt alles unverändert), sichert die Datenbank online, tauscht den Container (Lücke nur der Neustart) und rollt bei Fehlschlag mit den gesicherten Daten zurück.
- Auswahlfelder im NODE-Stil: Statt des Browser-Pfeils zeichnen alle `select` einen flachen Pfeil in der Nebentextfarbe. Auf der Regeln-Seite ist „Art“ jetzt der Segment-Schalter [ Erlauben | Blocken ].

### Behoben
- Nutzer sahen auf Regeln, Listen und Sicherheit in der Profilleiste die Profile aller anderen samt „Standard“ (nur die Namen, ändern oder öffnen ging schon vorher nicht). Die Leiste zeigt jetzt nur die eigenen Profile. Der UI-Test prüft das für die Nutzerrolle, auch die Adressen mit fremdem Profil (`?p=`, Formularfeld `p`).
- `deploy/docker-compose.yml` hat keinen Build-Fallback mehr. Vorher stoppte `docker compose up -d` bei einem noch nicht veröffentlichten Image Ostrich und baute lokal, der DNS war minutenlang weg. Jetzt bricht Compose ohne Image ab.

## [0.7.1] - 2026-12-20

### Geändert
- Karten-Zoom ruhiger: kleinere Stufen bei [+]/[−] (×1,25), Doppelklick ×1,5, Mausrad und Pinch weich und begrenzt. Das Mausrad zoomt nur nach einem Klick in die Karte oder mit Strg/Cmd, sonst scrollt die Seite.
- Der Reiter „Übersicht“ heißt jetzt „Statistik“ und hat keine zweite Leiste mehr. Die Karte steht auf der Startseite (mit Zoom, Zeitraum, Live und allen Feldern), der Unterreiter „Karte“ entfällt. Die Seite `/map` bleibt für die Karte selbst erhalten.
- Statistik und Start rechnen die Ersparnis für Nutzer aus den Profil-Zählern, wie die Tabelle darunter. Vorher passten Kachel und Tabelle nicht zusammen, wenn ein Gerät früher unter anderem Namen lief (zum Beispiel vor dem Umstieg auf zufällige Kennungen): Der Rest steht jetzt als Zeile „Frühere Geräte“ in der Tabelle.
- Log verdichtet: Gleiche Anfragen derselben Domain vom selben Gerät mit gleicher Aktion innerhalb von 2 Minuten stehen in einer Zeile mit Zähler („A, AAAA, HTTPS · ×3“) statt in mehreren. Wechselt die Aktion (erlaubt, geblockt), beginnt eine neue Zeile.
- Statistik ruhiger: Oben stehen die Zahlen, Ersparnis, das Anfragen-Diagramm und die Ranglisten. Antwortzeit, Verteilung, Upstream und die Nebenwerte sind unter „Technik“ eingeklappt. Die Kachel „Gespart“ zeigt ohne Werbe-Blocks „noch keine Werbe-Blocks“ statt einer Spanne von 0.
- Das Nutzer-Menü oben rechts nennt oben das Konto (Anmeldename) und die Rolle („Admin“ oder „Nutzer“). So sieht man, als wer man angemeldet ist, auch wenn zwei Konten denselben Anzeigenamen haben.
- Das SSO-Log nennt je Anmeldung den Anfang der `sub` und die Rolle (`oidc: Konto (sub …) als Admin`), ohne Namen oder Mail. Zusammen mit der Zeile davor mit den Gruppen und dem Namen im Nutzer-Menü zeigt das, wer sich angemeldet hat.

### Behoben
- Karte: Geräte tragen ihren Namen („iphone-15-pro“) statt der internen Kennung, auf der Karte, im Hover-Text und in der Geräteauswahl.
- Meldet sich dieselbe SSO-Person neu an und hat jetzt eine andere Rolle (zurückgestuft oder befördert), enden ihre älteren Sitzungen mit der alten Rolle sofort. Vorher blieben sie bis zu 12 Stunden gültig.

## [0.7.0] - 2026-12-20

### Wichtig beim Update
- **Datenbank-Schema 3** (Spalten `users.is_admin`, `profiles.upstream`): Ostrich legt sie beim Start selbst an. Ein Rückweg auf 0.6.0 startet mit neuerem Schema nicht mehr. Vorher `data/` sichern (der Update-Knopf tut das selbst).
- Einmalig von Hand: `git pull`, dann `docker compose up -d` im Ordner `deploy/` (baut und startet den Updater). In `deploy/.env` zusätzlich `OSTRICH_DEPLOY_DIR=<absoluter Pfad von deploy/>` setzen. Danach geht es per Knopf. Der Updater-Container ist Root auf dem Host (Docker-Socket). Wer das nicht will, löscht den Block `updater` aus `docker-compose.yml`, der Knopf erscheint dann nicht.

### Hinzugefügt
- Eigener Upstream je Profil: Auf der Profilseite wählt jeder Nutzer (und der Admin) für seine Profile Quad9, Cloudflare Security, Cloudflare, NextDNS oder Unbound, sonst gilt die Vorgabe des Servers. Nur Einträge dieser festen Liste, keine freien Adressen. Fällt der gewählte Upstream aus, antwortet der des Servers. Der gemeinsame Cache trennt die Einträge nach Upstream. Datenbank-Schema 3 (Spalte `upstream` bei Profilen, wird beim Start angelegt).
- Meldungen (Glocke) auch für Nutzer: Störungen des Servers ohne Technik und Hinweise zu den eigenen Geräten (noch nicht eingerichtet, über 7 Tage still). Updates und Umschaltvorschläge sehen nur Admins.
- Neue Meldung für den Admin: „Kein Upstream erreichbar“ und „Ein Upstream antwortet nicht“ mit den betroffenen Adressen. Die Glocke zählt jetzt live statt alle 6 Stunden.
- Update-Knopf: Unter „Meldungen“ erscheint bei einer neuen Version „Auf X.Y.Z aktualisieren“ (nur Admin, Same-Origin-geschützt). Ostrich bekommt dafür **keinen** Docker-Zugriff. Es legt nur `data/update/request.json` ab. Ein eigener Container `updater` (`deploy/updater/`, kein Port, einziger mit Docker-Socket) prüft die Version gegen die GitHub-Releases (nur veröffentlichte Releases, neuer als die laufende), lädt das Image, hält Ostrich an, sichert `data/` nach `data/backup/update-<alt>-<Zeit>.tar.gz` (die letzten drei bleiben), setzt `OSTRICH_VERSION` in `deploy/.env`, startet neu und prüft `/healthz`. Wird die neue Version nicht gesund, geht er selbst auf die alte Version und die gesicherten Daten zurück. Das Ergebnis steht in der Oberfläche. Aktualisiert wird nur auf Klick, nie von selbst. Geändert wird nur das Image, nicht die Dateien in `deploy/`.
- `tests/updater.sh` prüft den Updater mit einem Docker-Stellvertreter (Erfolg, Rollback, Pull-Fehler, Vorabversion, unbekannte oder manipulierte Version, alte Anfrage), in der CI.
- Signierte Apple-Profile: Ostrich signiert das `.mobileconfig` (CMS/PKCS#7) mit dem TLS-Zertifikat des Servers samt Kette. iOS und macOS zeigen es als „Verifiziert“ mit deiner Domain statt „Nicht signiert“. Die Signatur entsteht bei jedem Abruf neu, der Zertifikatswechsel braucht nichts. Ohne Zertifikat oder bei einem Fehler (Log-Zeile `profil: Signatur fehlgeschlagen`) kommt das Profil unsigniert. Unterstützt: ECDSA P-256/P-384 und RSA. Das ist Kosmetik: Es zeigt dem Nutzer, woher das Profil kommt, ändert aber nichts an der Sicherheit des DNS.

### Geändert
- Schrift der Oberfläche: JetBrains Mono statt IBM Plex Mono, bei etwas mehr Zeilenabstand (1,65). Besser lesbar bei Domains, Zahlen und Tabellen. Die Schrift liegt lokal im Binary (OFL 1.1, Lizenztext in `assets/`), kein CDN.
- Nutzer ohne Admin-Rechte haben jetzt „Einstellungen“ im Menü oben rechts (vorher „Konto“): Log-Freigabe und, nur bei Passwort-Konten, Passwort ändern. SSO-Konten sehen statt des Passwortfelds einen Hinweis. Die Checkbox steht neben ihrem Text, der Text nicht mehr in Versalien.
- Bei jeder SSO-Anmeldung schreibt Ostrich ins Log, welche Gruppen das Token trug und welche Admin- und Nutzer-Gruppe eingestellt sind (`docker compose logs ostrich | grep oidc`). Das hilft, wenn jemand unerwartet als Nutzer statt als Admin landet.
- `deploy/docker-compose.yml`: Image-Tag kommt aus `OSTRICH_VERSION` (Standard `0.7.0`). Von Hand aktualisierst du, indem du `OSTRICH_VERSION` in `.env` änderst, statt die Compose-Datei zu bearbeiten. So kollidiert `git pull` nicht mit deiner Version.
- Der Hinweis in der Meldung „Neue Version“ nannte nur `compose pull`. Mit dem festen Tag reicht das nicht: Zuerst `git pull`, dann `OSTRICH_VERSION` setzen, dann `pull` und `up -d`.
- Nutzer sehen jetzt auch Statistik und Karte, beschränkt auf ihre eigenen Geräte. Die Statistik zeigt Anfragen, Blocks, geschätzte Ersparnis und das Geräteranking. Die Karte hat alle bisherigen Funktionen (Zeitraum, Zoom, Live, Geräte- und Zielfelder), beim Server nur den Standort ohne Technik. Reiter „Übersicht“ für Nutzer.
- Die Karte zeigt dem Admin keine Anfragen von Geräten, deren Nutzer das Log nicht freigegeben hat (Kinderprofile bleiben sichtbar), wie schon im Log.
- Ist die Karte zentral aktiv, steht sie auch auf der Startseite (für Admin alle Geräte, für Nutzer nur die eigenen).
- Nutzer sehen bei den Listen keine Knöpfe mehr, die nur der Admin benutzen darf (Zeitpläne anlegen oder löschen, Listen neu laden). Ein Browser-Test prüft das für alle Seiten der Nutzer-Rolle.

### Behoben
- Geräteseite ruhiger: weniger Spalten, Protokoll, Antwortzeit und 7-Tage-Wert stehen klein unter dem Gerätenamen, die Spanne der Ersparnis steht nur noch als Hinweis, nichts bricht mehr um. „Neu anmelden“ und „Löschen“ haben den [ ]-Stil. Der graue Kasten um die Profilauswahl (Namenskollision der CSS-Klasse `pr`) ist weg.
- Startseite: Die Kachel „Gespart“ lief über den Rand. Sie zeigt jetzt wie die Statistik den Wert mit Einheit und die Spanne in der Unterzeile.

## [0.6.0] - 2026-12-20

### Wichtig beim Update
- **Datenbank statt Dateien:** Der Zustand liegt in `data/ostrich.db`, das Query-Log in `data/log.db` (beide SQLite). Vor dem Update `data/` sichern (siehe `docs/betrieb.md`). Der Container braucht Schreibrecht auf `data/`. Der Rückweg auf 0.5.5 startet leer: vorher `ostrich state-export` ausführen.
- **Festes Image:** `deploy/docker-compose.yml` nutzt `ghcr.io/0b-ivan/ostrich:0.6.0` statt `:main`. Ein Update ist damit ein bewusster Schritt: Tag ändern, `pull`, `up -d`.
- 0.5.4 und 0.5.5 enthielten die SQLite-Umstellung nie. Sie kam erst danach auf `main` (das Image `:main` meldete sich trotzdem als 0.5.5). Hier ist sie erstmals Teil eines Release.

### Hinzugefügt
- Einrichtungslink pro Gerät: Beim Anlegen oder Neu-Anmelden eines Geräts zeigt die Geräteseite einen Link `/e/…`, den du dem Gerät schicken kannst. Er braucht keinen Login, gilt 7 Tage und erkennt das System: iPhone/Mac bekommen „Profil laden“, Android Hostname und Schritte, Windows ein PowerShell-Skript für DoH, Linux die Anleitung. Der Token ist verschlüsselt und beglaubigt (Serverschlüssel `data/setuplink.key`), Ostrich speichert den Geräteschlüssel dafür nicht. Neu Anmelden oder Löschen des Geräts entwertet den Link.

### Geändert
- Zustand (Profile, Geräte, Nutzer, Einstellungen) liegt in SQLite (`data/ostrich.db`) statt in `state.toml`. Eine vorhandene `state.toml` wird beim ersten Start automatisch übernommen und als `state.toml.migrated` aufgehoben. Rückweg und Sicherung: `ostrich state-export <Datenverzeichnis> <Datei.toml>`, Einspielen mit `ostrich state-import`. Der Speicher ist hinter einer Schnittstelle (`Backend`) gekapselt, damit später Postgres passt.
- Query-Log in SQLite (`data/log.db`) statt Tagesdateien. Die Log-Seite durchsucht mit Filter (Domain, Gerät, Aktion) das ganze gespeicherte Log, mit „Ältere Anfragen“; Nutzer sehen weiter nur ihre eigenen Geräte. Geschrieben wird gebündelt im Hintergrund, der DNS-Pfad bleibt unverändert. Alte Tagesdateien werden beim ersten Start übernommen (danach `log/*.ndjson.gz.imported`, löschbar). REST: `GET /api/v1/log` kennt `q`, `device`, `action`, `since`, `before` und liefert `next`.
- Oben rechts steht jetzt der angemeldete Nutzer mit Name und Foto in Graustufen (ohne Foto: Initialen). Ein Klick öffnet ein Menü mit „Einstellungen“ (bei Nutzern „Konto“) und „Abmelden“. „Einstellungen“ ist damit nicht mehr in der Hauptleiste; die zweite Leiste (Allgemein, Nutzer, SSO, Sicherung) bleibt. Das Menü braucht kein JavaScript.
- Das Foto kommt aus dem SSO-Claim `picture`. Ostrich lädt es einmal beim Login selbst (nur https, max. 256 KiB, PNG/JPEG/GIF/WebP) und liefert es unter `/avatar` aus. Der Browser spricht nie mit dem Anmeldeserver.
- Neue Startseite nach dem Login (Reiter „Start“) statt direkt im Log: Zustand in einem Satz (Upstream), Anfragen, Blocks und geschätzte Ersparnis von heute, die eigenen Geräte mit „zuletzt gesehen“ und Einrichtungsstand, offene Hinweise aus der Glocke und Schnellaktionen. Nutzer sehen nur ihre Geräte und Zähler. Das Log bleibt ein eigener Reiter.
- Leere Zustände zeigen den nächsten Schritt: Das Log ohne Gerät bietet „Erstes Gerät anlegen“, mit Geräten aber ohne Anfragen die Geräteliste mit Link zur Einrichtung, und bei aktivem Filter „Filter lockern“. Der Platzhalter mit `<schlüssel>` entfällt. Auch Regeln, Listen und Geräte erklären, was zu tun ist.
- Admin ist eine Rolle, kein gemeinsamer Nutzer: Jeder Admin, der sich per SSO anmeldet, bekommt ein eigenes Konto (Kennung aus dem Benutzernamen, an die `sub` gebunden) mit eigenem Profil. Neue Profile und Geräte gehören ihm, so bleiben Gerätenamen getrennt. Ein Admin sieht weiter alle Geräte, Profile und Logs. Der Passwort-Admin bleibt der Notzugang. Die Nutzerseite zeigt „Admin“. Datenbank-Schema 2 (Spalte `is_admin`, wird beim Start angelegt).
- Unbound: Das Compose-File nutzt `klutchell/unbound:1.26.3` (gepflegt) statt `mvance/unbound:latest` (seit Oktober 2024 nicht mehr aktualisiert) und startet es mit der eigenen Konfiguration. Dependabot schlägt neue Image-Versionen in `deploy/docker-compose.yml` als Pull Request vor. Die Konfiguration antwortet nicht auf ANY, prüft Verweise entlang des Pfads, nutzt 1232 Byte EDNS-Puffer und verwirft zusätzlich Antworten mit Adressen aus 127.0.0.0/8, fc00::/7 und fe80::/10.
- Klartext-Anfragen an Unbound allokieren 4 KiB statt 64 KiB je Anfrage.
- Passwörter werden mit 600 000 PBKDF2-Runden gehasht (vorher 100 000). Bestehende Hashes bleiben gültig und werden beim nächsten erfolgreichen Login automatisch neu gespeichert.

### Entfernt
- Cloudflare Access für die Admin-Oberfläche (`access_listen`, `access_team`, `access_aud`). Die Oberfläche läuft mit Passwort oder SSO. Die JWT-Signaturprüfung für SSO bleibt (`src/jwt.rs`). Die drei Schlüssel in `ostrich.toml` werden ignoriert.

### Behoben
- Sicherheit: Ein einzelner Client konnte alle 256 DoT-Plätze belegen. Jetzt gelten höchstens 16 gleichzeitige DoT-Verbindungen je Adresse. DoH schließt Verbindungen, deren TLS-Aufbau oder Kopfzeilen länger als 10 Sekunden dauern, und nimmt höchstens 2048 gleichzeitige Verbindungen an (Schutz vor Slowloris).
- Sicherheit: Ostrich schickte die Anfrage des Clients unverändert an den Upstream, samt EDNS-Optionen wie Client-Subnetz, Cookie oder Padding. Die Antwort darauf landete im gemeinsamen Cache. Jetzt geht nur noch Frage, ID, RD und das DNSSEC-Bit (DO) weiter, mit fester Puffergröße 1232.
- Sicherheit: Mit dem alten gemeinsamen Schlüssel konnte man über den Namen in der Adresse (`/dns-query/<schlüssel>/<name>` bzw. `<name>--<schlüssel>.dns…`) das Profil eines echten Geräts wählen, etwa ein Kinderprofil umgehen. Der Name ist bei diesem Schlüssel jetzt nur noch ein Etikett mit `~` davor (klein geschrieben, z. B. `~handy`) und trifft nie ein Gerät. Log und Statistik zeigen solche Anfragen unter `~name`. Die Abschaltung des Altschlüssels (Einstellungen) bleibt der eigentliche Fix.
- Sicherheit: Die globale Login-Sperre (30 Fehlversuche von beliebigen Adressen) konnte jeder auslösen und damit den Admin 15 Minuten aussperren. Gesperrt wird nur noch je Adresse (5 Fehlversuche). Bei vielen Fehlversuchen von vielen Adressen wird jeder weitere Fehlversuch stärker gebremst (4 statt 1 Sekunde). Ein erfolgreicher Login setzt die Zählung der Adresse zurück.
- Sicherheit: Die Antwortzeit beim Login verriet, ob ein Benutzername existiert. Bei unbekanntem Namen wird jetzt gegen einen Dummy-Hash gerechnet.
- Das Prüfen des Passworts blockierte einen DNS-Arbeitsthread. Es läuft jetzt auf einem Blocking-Thread.

## [0.5.5] - 2026-12-20

### Geändert
- Gerätenamen gelten pro Nutzer: Jedes Gerät eines Nutzers bekommt eine interne Zufalls-Kennung, der gewählte Name ist nur noch das Anzeige-Label (in Geräteliste, Log, Statistik, Karte, API). Zwei Nutzer können beide „handy“ nennen. Bestehende Geräte, Adressen und QR-Codes ändern sich nicht.

## [0.5.4] - 2026-12-20

### Hinzugefügt
- Nur SSO (Passwort-Login aus): `/login` leitet gleich zum Anmeldeserver weiter, ohne die Ostrich-Seite zu zeigen. Nach Abmelden und Fehlern erscheint die Seite, keine Endlosschleife. Der Notzugang über 127.0.0.1 bleibt. Abschaltbar unter Einstellungen → SSO. Die Seite ist eine mittige Karte mit Knopf über die ganze Breite („Mit <Anmeldeserver> anmelden“), Kontextzeile und Hinweis „Abgemeldet“.

### Geändert
- Abhängigkeit `base64` 0.23.

## [0.5.3] - 2026-12-20

### Hinzugefügt
- SSO-Client-Secret über die Oberfläche setzbar (Einstellungen → SSO): Nur-Schreiben-Feld, danach nur „Gesetzt ✓“, ersetzen oder löschen. Ablage getrennt in `data/secrets.toml` (0600), nie im Export. `OSTRICH_OIDC_SECRET` in `.env` hat Vorrang und ist dann hier nicht änderbar.
- Qualitätsprüfungen: `deny.toml` mit Lizenzprüfung (nur freizügige Lizenzen), CodeQL für Rust und Workflows, Abdeckung im PR mit Untergrenze gegen Rückschritt, nächtliches Fuzzing (10 Minuten je Ziel, Funde als Artefakt), ausgewählte Pedantic-Lints in Clippy.

### Geändert
- Sicherheitsprüfung (`RustSec und Paketquellen`) läuft bei jedem Pull Request, damit sie als Pflicht-Check taugt.
- Oberfläche: dezente Trennlinien über jeder Abschnittsüberschrift (Einstellungen, Listen, Sicherheit, Statistik, Sicherung, Nutzer, SSO). Doppelte Linien am Ende von Listen entfallen.
- Einstellungen: Auswahlfelder (Block-Antwort, Log-Umfang, Aufbewahrung, Karte) sind Segment-Schalter statt untereinander stehender Radiobuttons. Es bleiben echte Radiobuttons, die Bedienung per Tastatur und Screenreader ändert sich nicht. Am Handy stehen lange Beschriftungen untereinander.
- Ablauf: Feature-Branch und Pull Request gegen `main`, Squash-Merge durch den Maintainer. Doku in CONTRIBUTING und `docs/entwicklung.md` angepasst.
- Abhängigkeiten: `toml` 1.2 (TOML-Spezifikation 1.1.0) und neue Hauptversionen der GitHub-Actions (checkout, upload/download-artifact, docker/*) aus den Dependabot-Vorschlägen.

## [0.5.2] - 2026-12-20

### Hinzugefügt
- Dual-Licensing: AGPL-3.0 plus kommerzielle Lizenz auf Anfrage (info@obivan.org). `LICENSE` (AGPL-3.0, Originaltext) und `CLA.md` für Beiträge von Dritten, Hinweise in README, `CONTRIBUTING.md` und Pull-Request-Vorlage.
- Profilvorlagen beim Anlegen: „Nur Werbung“, „Standard“, „Streng (Sicherheit)“, „Kind“ und „Fokus (Arbeit)“ (Social Media, Streaming und Spiele Mo bis Fr 8 bis 17 Uhr gesperrt). Auch per API (`from: "vorlage:kind"`, `GET /api/v1/templates`) und `ostrich ctl templates`.
- Sicherung: Konfiguration als Datei exportieren und importieren (Einstellungen › Sicherung, `GET /api/v1/export`, `POST /api/v1/import`, `ostrich ctl export` und `import`). Wählbar sind Profile, nur Regeln, nur Listen, Geräte (mit Geräteschlüssel-Hash, damit Handys nach dem Umzug weiterlaufen), Nutzer, Einstellungen und auf Wunsch das Admin-Passwort, auch für ein einzelnes Profil. Der Import prüft die Datei, zeigt eine Vorschau und sichert den alten Stand nach `data/backup/`. Secrets (`.env`, OIDC-Secret, API-Token), Log und Statistik gehören nie dazu.

## [0.5.1] - 2026-12-20

### Hinzugefügt
- Passwort-Login der Weboberfläche abschaltbar (Einstellungen → SSO), nur nach einer SSO-Anmeldung und solange SSO läuft. Notzugang vom Server selbst über 127.0.0.1 bleibt, wieder einschalten auch per `ostrich ctl password-login on`. API-Tokens sind nicht betroffen.

## [0.5.0] - 2026-12-20
### Hinzugefügt
- Anmeldung per SSO (OpenID Connect, z. B. Authentik, Keycloak, Authelia, Zitadel, Entra ID, Google, Pocket ID) zusätzlich zum Passwort: Authorization-Code-Fluss mit PKCE, Secret nur aus `OSTRICH_OIDC_SECRET`, Rolle aus Gruppen oder Admin-Mail. Neue Nutzer werden beim ersten Login mit eigenem Profil angelegt.
- Einstellungen → SSO: Eingabefelder, Rücksprung-Adresse zum Kopieren, Verbindungstest und Anleitung je Anbieter.
- Optionale Angaben aus dem ID-Token: `ostrich_profile`, `ostrich_max_profiles`, `ostrich_max_devices`, `ostrich_locked`, `ostrich_log`, dazu Name und Mail. Back-Channel-Logout beendet Sitzungen sofort. Optional Admin nur mit zweitem Faktor (`amr`).
- Log: Der Grund eines Blocks nennt jetzt die Quelle (Name der Liste, „Kategorie: …“ oder „Dienst: …“), auch in der Detailansicht und in der Tagesdatei (Feld `list`).

### Geändert
- Log am Handy: „Erlauben“ und „Blocken“ stehen in jeder Zeile (vorher nur mit Maus erreichbar).
- Listen: Abschnitte (Kategorien, Dienste, Sichere Suche, Zeitpläne, Eigene Listen) sind einklappbar. Die Seite ist am Handy etwa halb so lang. Der Zustand bleibt in der Sitzung erhalten.
- Doku: README und Doku zur neuen Navigation, Glocke und Unbound angepasst, Hinweise zur Erzeugung entfernt. Bilder neu, mit der Listen-Seite. `tests/shots.py` läuft aus einem frischen Klon (Testdaten `tests/data` waren durch `.gitignore` ausgeschlossen).
- Navigation: fünf Reiter statt zehn (Log, Übersicht, Filter, Geräte, Einstellungen) mit einer zweiten Leiste für die Unterseiten (Übersicht: Statistik, Karte · Filter: Regeln, Listen, Sicherheit, Profile · Einstellungen: Allgemein, Nutzer). Alle Adressen bleiben gleich. Passt am Handy in eine Zeile.
- Fehler behoben: Die Meldungsseite überschrieb das Aussehen anderer Hinweisboxen.
- Meldungen: Glocke im Kopf neben „Abmelden“, immer sichtbar, mit Zähler bei offenen Meldungen (statt eines Menüpunkts, der nur bei offenen Meldungen erschien). Unbound ohne das Modul subnetcache.

## [0.4.0] - 2026-12-20
### Hinzugefügt
- Unbound läuft als Sidecar in der Compose-Datei mit (nur 127.0.0.1:5335, DNSSEC). Ostrich wärmt ihn mit den meistgefragten Domains vor und vergleicht ihn mit dem aktiven Upstream. Ist er warm, erscheint die Empfehlung zum Umschalten. Umgeschaltet wird nur auf Knopfdruck. Dafür versteht Ostrich Klartext-DNS als Upstream (`dns://host:port`).
- Meldungen: neuer Menüpunkt mit „Neue Version verfügbar“ (GitHub-Releases, abschaltbar) und der Unbound-Empfehlung, Meldungen lassen sich ausblenden. API: `GET /api/v1/notifications`.

### Geändert
- Rust-Edition 2024.
- Doku: Bei Änderungen in `deploy/` vor dem Update im Checkout `git pull`. Roadmap: Hickory-Rekursor später testen.

## [0.3.0] - 2026-12-20

### Hinzugefügt
- Statistik „Eingespart“: geschätzte Datenmenge durch geblockte Werbe- und Tracker-Anfragen, insgesamt, je Profil und je Gerät (auch in der Geräte-Tabelle und als `saved_bytes_estimate` in der API). Klar als Schätzung gekennzeichnet, mit Spanne.
- Doku bleibt aktuell: API-Tabelle und `ostrich ctl`-Hilfe in `docs/api.md` entstehen aus dem Code, Tests werden rot, wenn sie oder die Config-Schlüssel-Doku nicht stimmen. Die Bilder in `docs/img` erzeugt `tests/shots.py` aus einer Testinstanz, der Workflow „Doku-Bilder“ öffnet nach jedem Release einen Pull Request nach staging.

### Geändert
- README und Doku auf den Stand 0.2.0 gebracht (Profile, Nutzer, zweiter Node, Updates mit dem fertigen Image), neue Bilder, keine veralteten Hinweise.

## [0.2.0] - 2026-12-20

### Hinzugefügt
- `ostrich ctl` kennt Profile, Geräte, Kategorien, Dienste und Nutzer (`--profile <id>` für Regeln und Listen). Die API hat Nutzer-Aufrufe.
- Geräte-Tabelle am Handy als gestapelte Blöcke statt breiter Tabelle.
- Mehrere Nutzer: Der Admin legt unter „Nutzer“ weitere Nutzer mit eigenem Passwort an. Jeder bekommt ein eigenes Profil, sieht und ändert nur seine Profile und Geräte (höchstens 5 Profile, 10 Geräte) und hat eine Seite „Konto“ für Passwort und Log-Freigabe. Standardmäßig sieht der Admin von einem Nutzer nur Zähler, keine Domains. Kinderprofile ändert nur der Admin, und er sieht deren Log immer. Anmeldung per OIDC (Authentik) folgt.
- Zweiter Node: Mit `sync_from` und `sync_token` holt ein Folge-Node Profile, Geräte, Regeln, Zeitpläne und Upstream vom Haupt-Node (alle `sync_interval_secs`, Vorgabe 60 s). Admin-Passwort, Statistik, Log und Cache bleiben je Node.
- API: Profile anlegen, umbenennen, löschen, Geräte zuordnen; Regeln, Listen, Kategorien, Dienste, Sichere Suche und Rebinding mit `?profile=`.
- Profile: Regeln, Listen, Kategorien, Dienste, Sicherheit, Sichere Suche und Zeitpläne gelten je Profil statt global. Jedes Gerät gehört zu genau einem Profil. Neue Seite „Profile“, Umschalter oben auf Regeln, Listen und Sicherheit, Spalte „Profil“ in der Geräte-Tabelle (Wechsel gilt sofort). Das bisherige Setup wird beim ersten Start zum Profil „Standard“, alte `state.toml`-Dateien werden ohne Verhaltensänderung übernommen. Die Blocklisten liegen weiterhin nur einmal im Speicher. Regeln, die aus dem Log heraus angelegt werden, gelten für das Profil des Geräts.
- `GET /api/v1/profiles`. Regeln und Listen der API gelten für „Standard“.

### Sicherheit
- Listen-Downloads sind auf 256 MiB und fünf Minuten begrenzt (zwischen zwei Stücken 60 Sekunden), ebenso Dateien auf der Platte. Antworten der Cloudflare-API und des Haupt-Nodes auf 16 MiB.
- SSRF-Schutz: Upstream-Adressen und Listen-Adressen von Nutzern müssen auf öffentliche Adressen zeigen (auch 100.64.0.0/10, IPv4-in-IPv6, Link-Local). Nutzer dürfen nur https-Listen eintragen, keine Dateipfade.
- `log_ring = 0` hält keinen Puffer mehr im RAM (er wuchs vorher ohne Grenze). Noch nicht geschriebene Log-Einträge sind auf 100 000 begrenzt.
- Login-Sperre: `X-Forwarded-For` zählt nur noch von vertrauten Proxys (`trusted_proxies`), sonst gilt die Verbindungsadresse.
- Das Image-Tag `latest` und `X.Y.Z` gibt es nur noch für Releases, die Tests und Rauchtest bestanden haben. Der Release-Workflow wird jetzt auch bei automatisch angelegten Tags gestartet.
- DoT: Der Zugang wird vor jeder Nachricht erneut geprüft. Ein entzogener Schlüssel funktioniert auf einer offenen Verbindung nicht weiter.
- Upstream-Antworten werden geprüft (ID, Antwort-Bit, Opcode, Frage, Größe). Eine unpassende Antwort gilt als Ausfall des Ziels.
- Das erste Admin-Passwort steht nicht mehr im Betriebslog, sondern in `data/erststart-passwort.txt` (nur für den Besitzer lesbar). Der gemeinsame Schlüssel steht nicht mehr im Startlog.
- Gerät löschen meldet Speicherfehler, statt einen noch gültigen Zugang als gelöscht zu zeigen.
- `hickory-proto` 0.26 (behebt die gemeldeten Lücken der 0.25-Reihe), `rustls-pemfile` entfällt.

### Hinzugefügt
- Tests für DoH und DoT mit TLS, Upstream-Ausfall, Systemtest im Container, Oberflächentest in Chromium, Fuzzing von DNS und DoH.
- Metriken: Antwortzeiten als Histogramm und Fehler im Hintergrund.
- Cache-Treffer und Filter ohne unnötige Kopien.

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

[Unveröffentlicht]: https://github.com/0b-ivan/ostrich/compare/v0.5.2...staging
[0.3.0]: https://github.com/0b-ivan/ostrich/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/0b-ivan/ostrich/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/0b-ivan/ostrich/commits/main
