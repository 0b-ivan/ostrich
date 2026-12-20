#!/bin/sh
# Ostrich-Updater. Wartet auf eine Auftragsdatei von Ostrich (data/update/request.json), prüft die Zielversion
# gegen die GitHub-Releases, sichert data/, tauscht das Image und rollt bei Fehlschlag zurück.
# Ostrich selbst hat keinen Docker-Zugriff. Dieses Skript vertraut der Auftragsdatei nur als Wunsch: Es nimmt
# ausschließlich eine Version der Form X.Y.Z, die als veröffentlichtes Release existiert und neuer als die laufende ist.
set -u

DIR="${OSTRICH_DEPLOY_DIR:?OSTRICH_DEPLOY_DIR fehlt}"
REPO="${OSTRICH_REPO:-0b-ivan/ostrich}"
API="${OSTRICH_API:-https://api.github.com}"
TICK="${OSTRICH_TICK:-2}"   # Sekunden zwischen Gesundheitsprüfungen
SERVICE="${OSTRICH_SERVICE:-ostrich}"
KEEP="${OSTRICH_UPDATE_BACKUPS:-3}"
DATA="$DIR/data"
UPD="$DATA/update"
REQ="$UPD/request.json"
STATUS="$UPD/status.json"
ALIVE="$UPD/alive"
ENVF="$DIR/.env"

cd "$DIR" || exit 1
PROJECT="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$(hostname)" 2>/dev/null)"
[ -n "$PROJECT" ] || { echo "Compose-Projekt nicht erkannt" >&2; exit 1; }
dc() { docker compose -p "$PROJECT" --project-directory "$DIR" -f "$DIR/docker-compose.yml" "$@"; }

STARTED=0; FROM=""; TO=""; BACKUP=""
status() { # state step message
  mkdir -p "$UPD"
  jq -n --arg state "$1" --arg step "$2" --arg msg "${3:-}" --arg from "$FROM" --arg to "$TO" \
        --arg backup "$BACKUP" --argjson started "$STARTED" --argjson now "$(date +%s)" \
    '{state:$state, step:$step, message:$msg, from:$from, to:$to, backup:$backup, started:$started, updated:$now}' \
    > "$STATUS.tmp" && mv "$STATUS.tmp" "$STATUS"
}

container() { dc ps -q "$SERVICE" 2>/dev/null | head -n1; }

current_version() {
  c="$(container)"; [ -n "$c" ] || return 0
  img="$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null)"
  printf '%s' "${img##*:}"
}
image_repo() {
  c="$(container)"; img="$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null)"
  printf '%s' "${img%:*}"
}

# Adresse des Admin-Listeners aus der Konfiguration (für die Gesundheitsprüfung von innen).
admin_addr() {
  a="$(sed -n 's/^[[:space:]]*admin_listen[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$DATA/ostrich.toml" 2>/dev/null | head -n1)"
  a="${a:-127.0.0.1:8080}"
  case "$a" in 0.0.0.0:*|\[::\]:*) a="127.0.0.1:${a##*:}";; esac
  printf '%s' "$a"
}

healthy() { # wartet bis zu 150 s auf drei grüne Antworten, der Container darf nicht neu starten
  c="$(container)"; [ -n "$c" ] || return 1
  r0="$(docker inspect -f '{{.RestartCount}}' "$c" 2>/dev/null)"
  addr="$(admin_addr)"; ok=0; i=0
  while [ "$i" -lt 75 ]; do
    i=$((i + 1)); sleep "$TICK"
    st="$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null)"
    r="$(docker inspect -f '{{.RestartCount}}' "$c" 2>/dev/null)"
    [ "$st" = "running" ] && [ "$r" = "$r0" ] || { ok=0; [ "$r" != "$r0" ] && return 1; continue; }
    if docker exec "$c" wget -q -T 3 -O /dev/null "http://$addr/healthz" 2>/dev/null; then
      ok=$((ok + 1)); [ "$ok" -ge 3 ] && return 0
    else
      ok=0
    fi
  done
  return 1
}

set_tag() { # schreibt OSTRICH_VERSION in .env, ohne die Datei zu ersetzen (Rechte und Inhalt bleiben)
  tmp="$(mktemp)"
  { [ -f "$ENVF" ] && grep -v '^OSTRICH_VERSION=' "$ENVF"; printf 'OSTRICH_VERSION=%s\n' "$1"; } > "$tmp"
  cat "$tmp" > "$ENVF"; rm -f "$tmp"
}

newer() { # $1 > $2 ? Ist $2 keine Version (z. B. latest), zählt jede Version als neuer.
  expr "$2" : '^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$' >/dev/null || return 0
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$1" ]
}

release_ok() {
  curl -fsS --max-time 20 -H 'accept: application/vnd.github+json' \
    "$API/repos/$REPO/releases/tags/v$1" 2>/dev/null \
    | jq -e --arg t "v$1" '.tag_name == $t and .draft == false and .prerelease == false' >/dev/null
}

prune_backups() {
  ls -1t "$DATA"/backup/update-*.tar.gz 2>/dev/null | tail -n +"$((KEEP + 1))" | while read -r f; do rm -f "$f"; done
}

rollback() { # $1 Grund
  status running "Zurückrollen" "$1"
  dc stop "$SERVICE" >/dev/null 2>&1
  if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
    rm -f "$DATA"/ostrich.db "$DATA"/ostrich.db-wal "$DATA"/ostrich.db-shm
    tar -xzf "$BACKUP" -C "$DATA"
  fi
  set_tag "$FROM"
  dc up -d --no-deps "$SERVICE" >/dev/null 2>&1
  if healthy; then
    status rolledback "Fertig" "$1 Ostrich läuft wieder auf $FROM, Daten aus der Sicherung wiederhergestellt."
  else
    status failed "Zurückrollen" "$1 Auch $FROM startet nicht. Sicherung: $BACKUP. Auf dem Server nachsehen: docker compose logs $SERVICE"
  fi
}

run_update() {
  want="$(jq -r '.version // empty' "$REQ" 2>/dev/null)"
  asked="$(jq -r '.requested // 0' "$REQ" 2>/dev/null)"
  rm -f "$REQ"
  STARTED="$(date +%s)"; TO="$want"; FROM="$(current_version)"; BACKUP=""
  status running "Prüfen"
  # Eine alte Anfrage (Updater war aus) wird nicht nachträglich ausgeführt.
  [ $(( $(date +%s) - ${asked:-0} )) -le 600 ] 2>/dev/null \
    || { status failed "Prüfen" "Die Anfrage war älter als 10 Minuten und wurde verworfen. Bitte neu auslösen."; return; }
  expr "$want" : '^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$' >/dev/null \
    || { status failed "Prüfen" "Ungültige Version in der Anfrage."; return; }
  [ -n "$FROM" ] || { status failed "Prüfen" "Laufender Container nicht gefunden."; return; }
  newer "$want" "$FROM" || { status failed "Prüfen" "$want ist nicht neuer als $FROM. Zurückstellen nur von Hand."; return; }
  release_ok "$want" || { status failed "Prüfen" "Kein veröffentlichtes Release v$want bei GitHub gefunden (oder GitHub nicht erreichbar)."; return; }
  repo="$(image_repo)"
  status running "Image laden"
  docker pull -q "$repo:$want" >/dev/null 2>&1 \
    || { status failed "Image laden" "Image $repo:$want ließ sich nicht laden. Es wurde nichts verändert."; return; }

  status running "Ostrich anhalten und sichern"
  dc stop "$SERVICE" >/dev/null 2>&1 || { status failed "Anhalten" "Ostrich ließ sich nicht anhalten."; return; }
  mkdir -p "$DATA/backup"
  BACKUP="$DATA/backup/update-$FROM-$(date +%Y%m%d-%H%M%S).tar.gz"
  if ! tar -czf "$BACKUP" -C "$DATA" --exclude=./backup --exclude=./update . 2>/dev/null; then
    rm -f "$BACKUP"; BACKUP=""
    set_tag "$FROM"; dc up -d --no-deps "$SERVICE" >/dev/null 2>&1
    status failed "Sichern" "Sicherung von data/ fehlgeschlagen (Platz?). Nichts geändert, Ostrich läuft wieder auf $FROM."
    return
  fi
  prune_backups

  status running "Neue Version starten"
  set_tag "$want"
  if ! dc up -d --no-deps "$SERVICE" >/dev/null 2>&1; then
    rollback "Version $want ließ sich nicht starten."; return
  fi
  status running "Gesundheit prüfen"
  if healthy; then
    status ok "Fertig" "Ostrich läuft jetzt auf $want. Sicherung: $BACKUP"
  else
    rollback "Version $want wurde nicht gesund."
  fi
}

mkdir -p "$UPD"
# Ein beim Neustart des Updaters hängengebliebener Lauf ist nicht fortsetzbar: als Fehler ausweisen.
if [ -f "$STATUS" ] && [ "$(jq -r '.state' "$STATUS" 2>/dev/null)" = "running" ]; then
  FROM="$(jq -r '.from' "$STATUS")"; TO="$(jq -r '.to' "$STATUS")"; STARTED="$(jq -r '.started' "$STATUS")"
  BACKUP="$(jq -r '.backup' "$STATUS")"
  status failed "Unterbrochen" "Der Updater wurde mitten im Lauf beendet. Zustand prüfen, Sicherung: ${BACKUP:-keine}."
fi
echo "Updater bereit: $DIR (Projekt $PROJECT)"
while :; do
  touch "$ALIVE"
  [ -f "$REQ" ] && run_update
  [ -n "${OSTRICH_ONCE:-}" ] && exit 0   # nur für den Test
  sleep 3
done
