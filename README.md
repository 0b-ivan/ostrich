# Ostrich

Kopf in den Sand, Werbung weg. Selbst gehosteter DNS-Filter (DoH).

**Stand: Phase 0 (Spike).** DoH (GET + POST, HTTP/1.1 + h2), eine oder mehrere Blocklisten (Hosts, AdBlock `||domain^`, Domainliste), Allow/Deny, Gerät über den URL-Pfad (`/dns-query/<gerät>`), Upstream DoH (Quad9). Geblockt = NXDOMAIN. Noch kein Cache, keine Logs, keine UI, kein DoT.

## Starten

```sh
cp deploy/ostrich.example.toml deploy/data/ostrich.toml   # anpassen, Zertifikat nach deploy/data legen
docker compose -f deploy/docker-compose.yml up --build
```

Lokal ohne Docker: `cargo run -- ostrich.toml`. Ohne `tls_cert` läuft Klartext-HTTP (Test).

Handy: Private DNS / DoH-URL `https://dns.example.com:8443/dns-query/mein-handy`. Browser-DoH (Firefox/Chrome) funktioniert mit derselben URL. Android „Privater DNS“ braucht DoT, kommt später.

Test: `curl --http2 -H 'content-type: application/dns-message' --data-binary @query.bin https://…/dns-query/x`

ARMv6 (Pi Zero): `deploy/build-armv6.sh`.

Lizenz: AGPL-3.0.
