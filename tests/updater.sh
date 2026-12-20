#!/bin/sh
# Test des Updaters mit einem falschen `docker` und `curl`: Erfolg, Rollback, abgelehnte Anfragen.
# Aufruf: tests/updater.sh   (braucht sh, jq, tar, GNU sort)
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/deploy/data/update"
D="$T/deploy"

# Falsches docker: Zustand in $T/state (tag=…, running=0/1), Verhalten über $T/mode.
cat > "$T/bin/docker" <<'F'
#!/bin/sh
T="$FAKE_T"; tag() { cat "$T/tag"; }
case "$1" in
  inspect)
    case "$*" in
      *Labels*) echo deploy ;;
      *Config.Image*) echo "ghcr.io/0b-ivan/ostrich:$(tag)" ;;
      *RestartCount*) echo 0 ;;
      *State.Status*) echo running ;;
    esac ;;
  pull) grep -q pullfail "$T/mode" && exit 1; exit 0 ;;
  exec) # Gesundheit: gesund außer die neue Version ist als „krank“ markiert
        grep -q "sick-$(tag)" "$T/mode" && exit 1; exit 0 ;;
  compose)
    shift; while [ "$1" = "-p" ] || [ "$1" = "--project-directory" ] || [ "$1" = "-f" ]; do shift 2; done
    case "$1" in
      ps) echo cid123 ;;
      stop) echo stopped >> "$T/log" ;;
      up) v="$(sed -n 's/^OSTRICH_VERSION=//p' "$FAKE_ENV" | tail -n1)"; [ -n "$v" ] && echo "$v" > "$T/tag"
          echo "up $(tag)" >> "$T/log" ;;
    esac ;;
esac
F
cat > "$T/bin/curl" <<'F'
#!/bin/sh
# Antwortet nur für v0.6.1 (Release), v0.7.0 (Vorabversion) kennt GitHub „draft“.
for a in "$@"; do last="$a"; done
case "$last" in
  */tags/v0.6.1) echo '{"tag_name":"v0.6.1","draft":false,"prerelease":false}' ;;
  */tags/v0.7.0) echo '{"tag_name":"v0.7.0","draft":false,"prerelease":true}' ;;
  *) exit 22 ;;
esac
F
cat > "$T/bin/hostname" <<'F'
#!/bin/sh
echo cid123
F
chmod +x "$T/bin/"*

export PATH="$T/bin:$PATH" FAKE_T="$T" FAKE_ENV="$D/.env" OSTRICH_DEPLOY_DIR="$D" OSTRICH_TICK=0 OSTRICH_ONCE=1
export OSTRICH_API="http://x"
touch "$D/docker-compose.yml"
fails=0
run() { # Name Version Mode  -> setzt Ausgangszustand, führt einen Lauf aus
  echo 0.6.0 > "$T/tag"; echo "$3" > "$T/mode"; : > "$T/log"; rm -f "$D/.env" "$D/data/update/status.json"
  echo "daten-alt" > "$D/data/ostrich.db"
  printf '{"version":"%s","requested":%s}' "$2" "$(date +%s)" > "$D/data/update/request.json"
  sh "$HERE/deploy/updater/updater.sh" >/dev/null
}
state() { jq -r .state "$D/data/update/status.json"; }
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: erwartet '$3', war '$2'"; fails=$((fails+1)); fi; }

run erfolg 0.6.1 ""
check "Erfolg: Status" "$(state)" ok
check "Erfolg: Tag" "$(cat "$T/tag")" 0.6.1
check "Erfolg: .env" "$(cat "$D/.env")" "OSTRICH_VERSION=0.6.1"
check "Erfolg: Sicherung da" "$(ls "$D"/data/backup/update-0.6.0-*.tar.gz | wc -l | tr -d ' ')" 1

run krank 0.6.1 "sick-0.6.1"
check "Rollback: Status" "$(state)" rolledback
check "Rollback: Tag" "$(cat "$T/tag")" 0.6.0
check "Rollback: .env" "$(cat "$D/.env")" "OSTRICH_VERSION=0.6.0"
check "Rollback: Daten" "$(cat "$D/data/ostrich.db")" daten-alt

run pullfail 0.6.1 pullfail
check "Pull-Fehler: Status" "$(state)" failed
check "Pull-Fehler: nichts angehalten" "$(grep -c stopped "$T/log" || true)" 0

run vorab 0.7.0 ""
check "Vorabversion abgelehnt" "$(state)" failed
run unbekannt 9.9.9 ""
check "Unbekannte Version abgelehnt" "$(state)" failed
run injektion '0.6.1;rm -rf /' ""
check "Ungültige Version abgelehnt" "$(state)" failed
run gleich 0.6.0 ""
check "Nicht neuer abgelehnt" "$(state)" failed

echo 0.6.0 > "$T/tag"; : > "$T/mode"; rm -f "$D/.env"
printf '{"version":"0.6.1","requested":1}' > "$D/data/update/request.json"
sh "$HERE/deploy/updater/updater.sh" >/dev/null
check "Alte Anfrage verworfen" "$(state)" failed

[ "$fails" -eq 0 ]
