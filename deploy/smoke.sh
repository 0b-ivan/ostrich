#!/bin/sh
# Rauchtest: startet das Binary (optional unter einem Emulator) mit TLS und fragt per DoH + HTTP/2 einen geblockten Namen.
# Aufruf: deploy/smoke.sh <binary> [runner-präfix, z. B. "qemu-arm -cpu arm1176"]
set -eu
BIN="$1"; shift
RUN="$*"
T=$(mktemp -d)
trap 'kill $PID 2>/dev/null || true; rm -rf "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/k.pem" -out "$T/c.pem" -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
printf '0.0.0.0 ads.example.com\n' > "$T/list.txt"
cat > "$T/ostrich.toml" <<EOF
listen = "127.0.0.1:18443"
tls_cert = "$T/c.pem"
tls_key = "$T/k.pem"
data_dir = "$T/data"
admin_listen = ""
lists = ["$T/list.txt"]
EOF
# shellcheck disable=SC2086
$RUN "$BIN" "$T/ostrich.toml" 2> "$T/log" &
PID=$!
# DoH-Pfad enthält einen zufälligen Schlüssel; Ostrich schreibt ihn beim Start ins Log.
SLUG=""
j=0
while [ -z "$SLUG" ]; do
  SLUG=$(sed -n 's|^DoH-Pfad: /dns-query/\([a-z0-9]*\)/.*|\1|p' "$T/log" | head -n1)
  j=$((j+1)); [ $j -gt 60 ] && { echo "kein DoH-Pfad im Log"; cat "$T/log"; exit 1; }
  [ -z "$SLUG" ] && sleep 1
done
# Frage: ads.example.com A, ID 0
printf '\000\000\001\000\000\001\000\000\000\000\000\000\003ads\007example\003com\000\000\001\000\001' > "$T/q.bin"
i=0
until curl -sk --http2 -o "$T/r.bin" -w '%{http_code}' -H 'content-type: application/dns-message' --data-binary @"$T/q.bin" https://localhost:18443/dns-query/$SLUG/smoke 2>/dev/null | grep -q 200; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "Server antwortet nicht"; cat "$T/log"; exit 1; }
  sleep 1
done
RCODE=$(od -An -tu1 -j3 -N1 "$T/r.bin" | tr -d ' ')
[ "$RCODE" = "131" ] || { echo "erwartet NXDOMAIN (Byte 131), bekam $RCODE"; cat "$T/log"; exit 1; }
echo "Rauchtest ok"
