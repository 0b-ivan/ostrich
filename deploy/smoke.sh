#!/bin/sh
# Rauchtest: startet das Binary (optional unter einem Emulator) mit TLS und fragt per DoH + HTTP/2 einen geblockten Namen.
# Aufruf: deploy/smoke.sh <binary> [qemu-aarch64]
set -eu
BIN="$1"; shift
T=$(mktemp -d)
PID=
cleanup() {
  if [ -n "${PID:-}" ]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/k.pem" -out "$T/c.pem" -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
# Eigener Zustand verhindert den Abruf der Erststartlisten.
mkdir "$T/data"
printf 'ads.example.com\n' > "$T/list.txt"
DEVICE=$(openssl rand -hex 8)
HASH=$(printf '%s' "$DEVICE" | openssl dgst -sha256 -r | cut -d' ' -f1)
cat > "$T/data/state.toml" <<EOF
legacy_off = true
devices = [{ name = "Test", hash = "$HASH", created = 0 }]
lists = [{ name = "Testliste", url = "$T/list.txt", enabled = true }]
EOF
cat > "$T/ostrich.toml" <<EOF
listen = "127.0.0.1:18443"
tls_cert = "$T/c.pem"
tls_key = "$T/k.pem"
data_dir = "$T/data"
admin_listen = ""
upstream = "http://localhost:0/dns-query"
map_enabled = false
list_update_hours = 0
preheat_top = 0
EOF
OSTRICH_ADMIN_PASSWORD=$(openssl rand -hex 16) "$@" "$BIN" "$T/ostrich.toml" 2>/dev/null &
PID=$!
# Frage: ads.example.com A, ID 0
printf '\000\000\001\000\000\001\000\000\000\000\000\000\003ads\007example\003com\000\000\001\000\001' > "$T/q.bin"
i=0
until curl -s --noproxy localhost --max-time 3 --http2 --cacert "$T/c.pem" \
    -o "$T/r.bin" -w '%{http_code}' -H 'content-type: application/dns-message' \
    --data-binary @"$T/q.bin" "https://localhost:18443/dns-query/$DEVICE" | grep -qx 200; do
  kill -0 "$PID" 2>/dev/null || { echo "Start fehlgeschlagen"; exit 1; }
  i=$((i+1)); [ $i -gt 60 ] && { echo "Server antwortet nicht"; exit 1; }
  sleep 1
done
RCODE=$(od -An -tu1 -j3 -N1 "$T/r.bin" | tr -d ' ')
[ "$RCODE" = "131" ] || { echo "erwartet NXDOMAIN (Byte 131), bekam $RCODE"; exit 1; }
echo "Rauchtest ok"
