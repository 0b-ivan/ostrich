# Roadmap

Stand 20. Dezember 2026 (Version 0.2.0). Befunde und Fundstellen stehen im [Review](review-2026-12-20.md). S ist eine lokale Änderung, M betrifft mehrere Module, L braucht eine eigene Umstellung. Risiko meint das Risiko der Änderung im Betrieb.

## Erledigt in 0.2.0

Hickory 0.26, Prüfung aller Upstream-Antworten, Entzug von Gerätezugängen auch bei offener DoT-Verbindung, keine Zugangsdaten im Betriebslog, Größen- und Zeitlimits für Listen, Speichergrenzen bei `log_ring = 0`, SSRF-Schutz für Upstream und Listen, getrennte Image-Tags, Proxy-Vertrauen bei der Anmeldesperre, Gerätetabelle am Handy.

## Jetzt

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| Ausweichziele beim Speichern erhalten | Bei einer Änderung der Log-Einstellung bleiben alle Ziele erhalten. Nur geänderte Ziele prüfen. Drei Ziele und einen Ausfall im Test abdecken. | S | mittel |

## Als Nächstes

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| HTTP-Arbeit begrenzen | Gleichzeitige Verbindungen, Header- und Lesezeiten begrenzen. Passwortprüfung vom Tokio-Worker trennen. Mit parallelen Logins und DNS-Anfragen messen. | M | mittel |
| Geheimnisse einheitlich vergleichen | Geprüfte Vergleiche mit konstanter Laufzeit für API, Metriken und Altzugang verwenden. Zugriff auf Zustandsdateien begrenzen. Geräteabgleich mit bis zu 50 Geräten messen und Altzugang kontrolliert auslaufen lassen. | M | mittel |
| Änderungen am Filter ordnen | Gleichzeitige Listenabrufe zusammenfassen. Vor dem Tausch Stand der Quellen prüfen. Langsamen und schnellen Download sowie gleichzeitige Regeländerung nachstellen. | M | mittel |
| Fehler im Resolver typisieren | Eigenes Enum für Anfragen, Upstream und Antwortprüfung. HTTP-Status, SERVFAIL und Verbindungsende in Tests festschreiben. Keine Textpräfixe mehr auswerten. | M | mittel |
| Messwerte richtig zuordnen | SafeSearch-Treffer, Hintergrundarbeit und Zielausfälle getrennt zählen. Klassisches TCP als DNS führen. Letzten Erfolg und aktive Listenmenge bei Downloadfehlern anzeigen. Namen für Metriken korrekt maskieren. | M | mittel |
| Datenverlust sichtbar machen | Defekte Statistik vor Überschreiben sichern, Fehler beim Schreiben und Beenden melden. Mit unbeschreibbarem Ziel und unterbrochenem Speichern testen. | M | mittel |
| Rückkehr zur vorherigen Version proben | Verschlüsselte Sicherung von Konfiguration, Zustand und TLS-Material mit Zugriffsrechten dokumentieren. Mit synthetischen Daten und altem Image-Digest wiederherstellen, anschließend DoH und DoT prüfen. | M | mittel |
| Release nachvollziehbar machen | Actions und Basisimages auf feste Stände setzen. SBOM und Signatur je Digest veröffentlichen, Verifikation dokumentieren. Pro Plattform mit unveröffentlichtem Testimage proben. | M | mittel |
| Fehler und Fokus erhalten | Beim Live-Update Fokus erhalten, fehlgeschlagene Abrufe und Formulareingaben melden. Schaltern und Löschknöpfen eindeutige Namen geben. | M | niedrig |

## Später

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| Cache und Statistik unter Last messen | p50, p95 und Speicher bei voller Belegung, Verdrängung, Export und parallelem Zugriff auf amd64 und arm64 messen. Erst danach Sperrdauer oder Datenhaltung ändern. | M | niedrig |
| Oberfläche mit lokalen Testquellen prüfen | Kategorie wirklich abrufen, Einstellungen mit lokalem Upstream speichern und Anfragen mit Teststandorten auf der Karte prüfen. Tastaturwege, Zeittexte und Tabellen für Diagramme prüfen. | M | niedrig |
| Container ohne Root im Betrieb prüfen | Hohe interne Ports und getrennte Netze mit den vorhandenen Proxys erproben. DoT, Client-Zuordnung und Schreibrechte des Datenverzeichnisses prüfen. | M | hoch |
| Ausfall und Erholung länger beobachten | Externe Auflösung getrennt von Prozesszustand und Rückstellzeit überwachen. Neustart, abgelaufenen Cache, Wiederanlauf und zweiten Knoten im Testnetz vergleichen. | L | mittel |
| Nativer rekursiver Modus testen | Den Rekursor von Hickory (die DNS-Bibliothek, die Ostrich schon nutzt) als eigenen Upstream erproben, sobald er reif ist, vor allem bei DNSSEC. Prüfen: Antworten und Zeiten gegen Unbound, Verhalten bei kaputten Nameservern. Bis dahin bleibt Unbound als Sidecar. Ein eigener Nachbau von Unbound ist ausdrücklich nicht geplant. | L | hoch |
| Mehrsprachige Oberfläche (Deutsch und Englisch) | Oberfläche, Fehlermeldungen, Setup-Seiten und Doku in DE und EN. Sprache aus der Browser-Einstellung (`Accept-Language`), mit Umschalter und Ablage im Konto. Prüfung: Jeder Text hat beide Sprachen, ein Test findet fehlende Schlüssel, Ausgabe und Datum folgen der Sprache. Bau sinnvoll erst nach dem Zerlegen von `admin.rs` oder beim Wechsel auf Templates, weil die Texte heute als `format!`-HTML im Code stehen. | L | mittel: Texte verteilen sich über viele Dateien |
| Einrichtungsschlüssel pro Nutzer | Ein Schlüssel nur zum Einrichten: Ein unbekannter Gerätename legt automatisch ein neues Gerät im Konto dieses Nutzers an, mit eigenem Schlüssel (Widerruf pro Gerät bleibt). Abschaltbar, mit Limit (10 Geräte). Prüfung: Der Einrichtungsschlüssel beantwortet selbst keine Anfragen, ein Gerät über dem Limit wird abgelehnt, abgeschaltet legt er nichts an. Nicht als dauerhafter Zugang je Nutzer: Das wäre der alte gemeinsame Schlüssel, nur pro Nutzer, und der Gerätename wäre frei erfunden. | M | mittel: neuer Weg, Geräte ohne Anmeldung anzulegen |
