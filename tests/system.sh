#!/bin/sh
# Vorher das Image als ostrich:ci bauen.
set -eu
cd "$(dirname "$0")"
FIXTURES=$(mktemp -d)
export FIXTURES
compose() {
    docker compose --env-file /dev/null -p "ostrich-test-$$" -f system.yml "$@"
}
cleanup() {
    result=$?
    compose down -v --timeout 5 || result=$?
    rm -rf "$FIXTURES"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir "$FIXTURES/server" "$FIXTURES/client"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=ostrich -addext 'subjectAltName=DNS:ostrich,DNS:*.dns.test' \
    -keyout "$FIXTURES/server/key.pem" -out "$FIXTURES/client/cert.pem" 2>/dev/null
cp "$FIXTURES/client/cert.pem" "$FIXTURES/server/"
cp ../scripts/smoke.py ../scripts/smoke.sh system.py "$FIXTURES/client/"
openssl rand -hex 32 > "$FIXTURES/client/metrics"
openssl rand -hex 8 > "$FIXTURES/client/device"
hash=$(tr -d '\n' < "$FIXTURES/client/device" | openssl dgst -sha256 -r | cut -d' ' -f1)
printf 'blocked.test\n' > "$FIXTURES/server/liste.txt"
cat > "$FIXTURES/server/state.toml" <<EOF
legacy_off = true
lists = [{ name = "Testliste", url = "/test/liste.txt", enabled = true }]
devices = [{ name = "Test", hash = "$hash", created = 0 }]
EOF
cat > "$FIXTURES/server/ostrich.toml" <<EOF
listen = "ostrich:8443"
dot_listen = "ostrich:8853"
dot_domain = "dns.test"
tls_cert = "/test/cert.pem"
tls_key = "/test/key.pem"
admin_listen = "ostrich:8080"
metrics_token = "$(cat "$FIXTURES/client/metrics")"
upstream = "http://check:8053/dns-query"
local_zones = ["example.com"]
log_mode = "aus"
EOF
# Beide Container laufen als unprivilegierte Nutzer. Das Elternverzeichnis bleibt privat.
chmod 755 "$FIXTURES/client" "$FIXTURES/server"
chmod 444 "$FIXTURES/client/"* "$FIXTURES/server/"*
compose up --abort-on-container-exit --exit-code-from check --attach check
