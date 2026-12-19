# Roadmap

Stand 20. Dezember 2026. Befunde und Fundstellen stehen im [Review](review-2026-12-20.md). S ist eine lokale Änderung, M betrifft mehrere Module, L braucht eine eigene Umstellung. Risiko meint das Risiko der Änderung im Betrieb.

## Jetzt

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| Zielstand vor der Übernahme festlegen | Auf main entfällt ARMv6. Die Karte ist dort immer enthalten. Entscheiden, welche Ziele weiter unterstützt werden. Die [fünf Konflikte](review-2026-12-20.md#abgleich-mit-main) einzeln auflösen. Filterreihenfolge, Listen, Geräteadressen, alte Zustandsdateien und alle vorgesehenen Builds erneut prüfen. | M | hoch |
| Hickory aktualisieren | Speicherbedarf und Laufzeit des DNS-Parsers begrenzen. Vor dem Wechsel auf eine Version ab 0.26.2 dieselben synthetischen Nachrichten mit beiden Versionen vergleichen. Alte Cache-Dateien, EDNS, HTTPS/SVCB und ARMv6 prüfen. Beide RustSec-Prüfungen müssen bestehen. | L | hoch |
| Upstream-Antworten einheitlich prüfen | Nur passende DNS-Antworten übernehmen. Länge, Antwortbit, ID und Frage prüfen. Für SafeSearch, Erneuerungen und normale Antworten dieselben Filter und Rebinding-Regeln anwenden. Fehlerfall und Ausweichziel mit lokalem Upstream testen. | M | hoch |
| Entzug eines Gerätezugangs durchsetzen | Bei Schreibfehlern in der Oberfläche und API keinen Erfolg melden. Nach erfolgreichem Entzug auch eine schon offene DoT-Verbindung vor der nächsten Anfrage prüfen. Altzugang und Ablaufzeit einbeziehen. | M | hoch |
| Zugangsdaten aus dem Betriebslog nehmen | Erstzugang, Schnellstart und Pi-Rauchtest zusammen umstellen. Den gemeinsamen Pfad nicht mehr ausgeben. Für `tracing` nur Ereignis, Protokoll und Fehlerklasse zulassen. Testlauf auf Namen, Domains, Adressen und Zugangsdaten im Betriebslog prüfen. Query-Log getrennt behandeln. | M | mittel |
| Start und Listenabruf begrenzen | Fehlende explizite Konfiguration melden. Aus letzter gültiger Kopie starten. Download samt Inhalt zeitlich und nach Größe begrenzen. Bei Fehler die alte Kopie und den wirksamen Filter erhalten. | M | hoch |
| Speichergrenzen einhalten | Verhalten bei `log_ring = 0` festlegen. Pro Tag nur eine begrenzte Zahl frei benannter Geräte führen. Obergrenzen bei langem Testlauf und ohne Query-Log überprüfen. | S | mittel |
| Ziele für Listen und Upstream-Tests begrenzen | Beim Upstream-Test aufgelöste Ziele vor dem Verbinden prüfen. Für eigene Listen erlaubte Protokolle und lokale Pfade getrennt festlegen. Bestehende interne Quellen vorab erfassen. | M | hoch |
| Ausweichziele beim Speichern erhalten | Bei einer Änderung der Log-Einstellung bleiben alle Ziele erhalten. Nur geänderte Ziele prüfen. Drei Ziele und einen Ausfall im Test abdecken. | S | mittel |
| Image-Tags trennen | `latest` nur für erfolgreich geprüfte Multiarch-Releases verwenden. Laufende Installationen vor der Änderung auf einen festen Digest einstellen. | S | mittel |

## Als Nächstes

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| Proxy-Vertrauen und Anmeldesperre vereinheitlichen | Gegenstelle aus der Verbindung übernehmen. Weiterleitungsheader nur vom konfigurierten Proxy akzeptieren. Sperrzeiten, vollständigen Ursprung, Secure-Cookie, abgelaufene Sitzungen und HSTS am TLS-Endpunkt testen. | M | mittel |
| HTTP-Arbeit begrenzen | Gleichzeitige Verbindungen, Header- und Lesezeiten begrenzen. Passwortprüfung vom Tokio-Worker trennen. Mit parallelen Logins und DNS-Anfragen messen. | M | mittel |
| Geheimnisse einheitlich vergleichen | Geprüfte Vergleiche mit konstanter Laufzeit für API, Metriken und Altzugang verwenden. Zugriff auf Zustandsdateien begrenzen. Geräteabgleich mit bis zu 50 Geräten messen und Altzugang kontrolliert auslaufen lassen. | M | mittel |
| Änderungen am Filter ordnen | Gleichzeitige Listenabrufe zusammenfassen. Vor dem Tausch Stand der Quellen prüfen. Langsamen und schnellen Download sowie gleichzeitige Regeländerung nachstellen. | M | mittel |
| Fehler im Resolver typisieren | Eigenes Enum für Anfragen, Upstream und Antwortprüfung. HTTP-Status, SERVFAIL und Verbindungsende in Tests festschreiben. Keine Textpräfixe mehr auswerten. | M | mittel |
| Messwerte richtig zuordnen | SafeSearch-Treffer, Hintergrundarbeit und Zielausfälle getrennt zählen. Klassisches TCP als DNS führen. Letzten Erfolg und aktive Listenmenge bei Downloadfehlern anzeigen. Namen für Metriken korrekt maskieren. | M | mittel |
| Datenverlust sichtbar machen | Defekte Statistik vor Überschreiben sichern, Fehler beim Schreiben und Beenden melden. Mit unbeschreibbarem Ziel und unterbrochenem Speichern testen. | M | mittel |
| Rückkehr zur vorherigen Version proben | Verschlüsselte Sicherung von Konfiguration, Zustand und TLS-Material mit Zugriffsrechten dokumentieren. Mit synthetischen Daten und altem Image-Digest wiederherstellen, anschließend DoH und DoT prüfen. | M | mittel |
| Release nachvollziehbar machen | Actions und Basisimages auf feste Stände setzen. SBOM und Signatur je Digest veröffentlichen, Verifikation dokumentieren. Pro Plattform mit unveröffentlichtem Testimage proben. | M | mittel |
| Bedienung bei 390 Pixeln sichern | Lange Gerätenamen umbrechen, Aktionen und Speichern sichtbar halten. Navigation als scrollbar erkennbar machen. Tests mit maximaler Namenslänge und Tastatur ergänzen. | S | niedrig |
| Fehler und Fokus erhalten | Beim Live-Update Fokus erhalten, fehlgeschlagene Abrufe und Formulareingaben melden. Schaltern und Löschknöpfen eindeutige Namen geben. | M | niedrig |

## Später

| Aufgabe | Nutzen und Prüfkriterium | Aufwand | Risiko |
|---|---|---|---|
| Cache und Statistik unter Last messen | p50, p95 und Speicher bei voller Belegung, Verdrängung, Export und parallelem Zugriff auf dem Pi Zero messen. Erst danach Sperrdauer oder Datenhaltung ändern. | M | niedrig |
| Oberfläche mit lokalen Testquellen prüfen | Kategorie wirklich abrufen, gültige Einstellungen speichern und die Karte mit kleinen lokalen Standortdaten betreiben. Tastaturwege, Zeittexte und Tabellen für Diagramme prüfen. | M | niedrig |
| Container ohne Root im Betrieb prüfen | Hohe interne Ports und getrennte Netze mit den vorhandenen Proxys erproben. DoT, Client-Zuordnung und Schreibrechte des Datenverzeichnisses prüfen. | M | hoch |
| Ausfall und Erholung länger beobachten | Externe Auflösung getrennt von Prozesszustand und Rückstellzeit überwachen. Neustart, abgelaufenen Cache, Wiederanlauf und zweiten Knoten im Testnetz vergleichen. | L | mittel |
