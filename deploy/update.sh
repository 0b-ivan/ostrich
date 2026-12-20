#!/bin/sh
# Update von Hand mit kürzester Lücke: Image holen und Datenbank online sichern, während Ostrich weiterläuft.
# Erst dann wird der Container getauscht (Lücke = Neustart, wenige Sekunden). Fehlt das Image oder schlägt die
# Sicherung fehl, bleibt alles unverändert. Startet die neue Version nicht, kommt die alte samt Daten zurück.
# Aufruf im Ordner deploy/ (oder mit Pfad): ./update.sh X.Y.Z
set -eu
cd "$(dirname "$0")"

v="${1:-}"
expr "$v" : '^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$' >/dev/null || { echo "Aufruf: ./update.sh X.Y.Z" >&2; exit 2; }
ENVF=.env
dc() { docker compose "$@"; }

c="$(dc ps -q ostrich | head -n1)"
img=""; [ -z "$c" ] || img="$(docker inspect -f '{{.Config.Image}}' "$c")"
old="${img##*:}"
repo="${img%:*}"; repo="${repo:-ghcr.io/0b-ivan/ostrich}"
[ -n "$old" ] || { echo "Ostrich läuft nicht, kein Rückweg möglich. Erst starten: docker compose up -d" >&2; exit 1; }
[ "$old" != "$v" ] || { echo "Ostrich läuft schon auf $v."; exit 0; }

set_tag() {
  tmp="$(mktemp)"
  { [ -f "$ENVF" ] && grep -v '^OSTRICH_VERSION=' "$ENVF"; printf 'OSTRICH_VERSION=%s\n' "$1"; } > "$tmp" || true
  cat "$tmp" > "$ENVF"; rm -f "$tmp"
}

echo "== Vorbereiten (Ostrich läuft weiter)"
docker pull "$repo:$v" || { echo "Image $repo:$v gibt es nicht (oder noch nicht). Nichts verändert, Ostrich läuft auf $old." >&2; exit 1; }
docker pull alpine:3 >/dev/null
git pull --ff-only -q || echo "Hinweis: git pull ging nicht, die Compose-Datei bleibt, wie sie ist."
OSTRICH_VERSION="$v" dc pull --quiet unbound 2>/dev/null || true
OSTRICH_VERSION="$v" dc config -q

echo "== Online sichern (Ostrich läuft weiter)"
# data/ gehört root, deshalb läuft alles, was dort schreibt, im Container. Die Datenbank wird mit SQLite-.backup
# kopiert (konsistent bei laufendem Betrieb), der Rest (Konfiguration, Zertifikate, Schlüssel) ist klein und ruhig.
b="update-$old-$(date +%Y%m%d-%H%M%S)"
docker run --rm -v "$PWD/data:/data" alpine:3 sh -c "
  set -e; apk add -q --no-cache sqlite >/dev/null; mkdir -p /data/backup/$b
  [ ! -f /data/ostrich.db ] || sqlite3 /data/ostrich.db '.backup /data/backup/$b/ostrich.db'
  tar cf - -C /data --exclude=./backup --exclude=./ostrich.db --exclude=./ostrich.db-wal --exclude=./ostrich.db-shm . | tar xf - -C /data/backup/$b
  ls -1dt /data/backup/update-*/ | tail -n +4 | xargs -r rm -rf
" || { echo "Sicherung fehlgeschlagen. Nichts verändert, Ostrich läuft auf $old." >&2; exit 1; }
echo "Sicherung: data/backup/$b/"

echo "== Tauschen auf $v (Lücke nur für den Neustart)"
set_tag "$v"
dc up -d --no-build --no-deps ostrich
ok=0; i=0
while [ "$i" -lt 40 ]; do
  i=$((i + 1)); sleep 3
  n="$(dc ps -q ostrich | head -n1)"
  if [ -n "$n" ] && [ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$n")" = "running 0" ]; then
    ok=$((ok + 1)); [ "$ok" -ge 5 ] && break
  else
    ok=0; [ -z "$n" ] || [ "$(docker inspect -f '{{.RestartCount}}' "$n")" = "0" ] || break
  fi
done

if [ "$ok" -ge 5 ]; then
  echo "Ostrich läuft auf $v."
  exit 0
fi

echo "== $v startet nicht, zurück auf $old" >&2
dc stop ostrich || true
docker run --rm -v "$PWD/data:/data" alpine:3 sh -c "
  rm -f /data/ostrich.db /data/ostrich.db-wal /data/ostrich.db-shm
  cp -a /data/backup/$b/. /data/"
set_tag "$old"
dc up -d --no-build --no-deps ostrich
echo "Zurück auf $old, Daten wiederhergestellt (data/backup/$b/). Fehler ansehen: docker compose logs ostrich" >&2
exit 1
