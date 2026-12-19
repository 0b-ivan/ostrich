# Messwerte

Stand 2026-12-19. Gemessen auf dem Server selbst (x86_64, 16 GB RAM, Rechenzentrum Falkenstein), nicht von einem Endgerät. Der Weg zum Gerät (Mobilfunk, WLAN, Entfernung) fehlt, die Werte sind Serverzeiten.

**Methode:** curl, eine HTTP/2-Verbindung pro Lauf, Zeit bis zum ersten Antwortbyte, zwei Aufwärmanfragen verworfen. DoT mit einem Python-Client über eine TLS-Verbindung. Ostrich-DoH lief über einen Reverse-Proxy (TLS-Terminierung, ein zusätzlicher Hop). Die Anbieter wurden vom selben Server mit denselben Anfragen gemessen.

## DoH, Cache-Treffer (example.com, je 200 Anfragen)

| Ziel | Median | p95 |
|---|---|---|
| Ostrich (via Proxy) | 1,4 ms | 2,0 ms |
| NextDNS (anonym) | 3,2 ms | 3,5 ms |
| Cloudflare 1.1.1.1 | 7,0 ms | 7,6 ms |
| Quad9 | 21,8 ms | 22,5 ms |

## DoH, Cache-Fehlschlag

Populäre Domains (120 verschiedene, bei Ostrich nicht im Cache, bei den Anbietern warm):

| Ziel | Median | p95 |
|---|---|---|
| Ostrich (Upstream Quad9) | 102,8 ms | 830 ms |
| Quad9 direkt | 159,0 ms | 711 ms |
| Cloudflare | 7,8 ms | 11,1 ms |
| NextDNS | 7,7 ms | 23,2 ms |

Zufällige Namen unter example.com (je 200, erzwingen Rekursion): Ostrich 117 ms (p95 997 ms), Quad9 63 ms (p95 1057 ms), Cloudflare 13 ms (p95 16 ms), NextDNS 19 ms (p95 20 ms).

Das heißt: Bei Cache-Fehlschlägen bestimmt der Upstream die Zeit. Quad9 ist hier der langsamste, aber filtert Schadseiten. Der Cache, Prefetch und das Vorwärmen sorgen dafür, dass die meisten Anfragen gar nicht dorthin gehen.

## Weitere Werte

- Geblockt (Filter, kein Upstream), DoH: Median 1,7 ms, p95 2,7 ms.
- DoT, Cache-Treffer (200 Anfragen): Median 0,3 ms, p95 0,4 ms (ohne Proxy, ohne HTTP).

## Ressourcen und Last (DoT, Cache-Treffer, Python-Client auf demselben Server)

RAM 212 bis 262 MiB mit Karten-Modul und Standortdatenbank, im Leerlauf und unter Last gleich. CPU im Leerlauf 0 %, unter Last bis rund 70 % eines Kerns.

| Verbindungen | Anfragen/s | Median | p95 |
|---|---|---|---|
| 16 | 4258 | 3,3 ms | 5,0 ms |
| 64 | 3624 | 13,9 ms | 18,0 ms |
| 256 | 613 | 59 ms | 97 ms |

Der Client (ein Python-Prozess) war ab 64 Verbindungen der Engpass, nicht der Server. Ostrich lässt höchstens 256 gleichzeitige DoT-Verbindungen zu, darüber wird abgewiesen.

## Nicht gemessen

- Lauf auf dem Raspberry Pi Zero (nur unter Emulation geprüft). RAM ohne Karten-Modul ist nicht bekannt.
- Messung von einem Endgerät aus.
- Die Antwortzeiten der Statistik-Seite sind Schätzwerte aus Zeit-Eimern, nicht aus Einzelmessungen.
