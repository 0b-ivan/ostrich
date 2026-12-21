#!/bin/sh
# DoQ mit einem unabhängigen Client (aioquic, `pip install aioquic`). Vorher `cargo build` ausführen.
set -eu
cd "$(dirname "$0")/.."
DIR=$(mktemp -d)
trap 'kill "${PID:-0}" 2>/dev/null || true; rm -rf "$DIR"' EXIT INT TERM
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=ostrich -addext 'subjectAltName=DNS:dns.test,DNS:*.dns.test' \
    -keyout "$DIR/key.pem" -out "$DIR/cert.pem" 2>/dev/null
KEY=$(openssl rand -hex 8)
HASH=$(printf '%s' "$KEY" | openssl dgst -sha256 -r | cut -d' ' -f1)
mkdir "$DIR/data"
printf 'blocked.test\n' > "$DIR/liste.txt"
cat > "$DIR/data/state.toml" <<EOF
legacy_off = true
lists = [{ name = "Testliste", url = "$DIR/liste.txt", enabled = true }]
devices = [{ name = "test", hash = "$HASH", created = 0 }]
EOF
cat > "$DIR/ostrich.toml" <<EOF
listen = "127.0.0.1:18443"
doq_listen = "127.0.0.1:18853"
dot_domain = "dns.test"
tls_cert = "$DIR/cert.pem"
tls_key = "$DIR/key.pem"
admin_listen = "127.0.0.1:18080"
data_dir = "$DIR/data"
log_mode = "aus"
upstream = "dns://127.0.0.1:9"
EOF
target/debug/ostrich "$DIR/ostrich.toml" > "$DIR/log" 2>&1 &
PID=$!
i=0
until grep -q "DoQ lauscht" "$DIR/log"; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || { cat "$DIR/log"; exit 1; }
    sleep 0.1
done
python3 -B tests/doq_interop.py 18853 test "$KEY" "$DIR/cert.pem"
