#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
mkdir -p "$ROOT/.smoke-real"
WORK=$(mktemp -d "$ROOT/.smoke-real/run.XXXXXX")
NATIVE_WORK=$(cd "$WORK" && (pwd -W 2>/dev/null || pwd))
GO=${GO:-go}
if ! command -v "$GO" >/dev/null 2>&1 && [ -x "/c/Program Files/Go/bin/go" ]; then
  GO="/c/Program Files/Go/bin/go"
fi
PYTHON=${PYTHON:-python}
SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SUFFIX=.exe ;; esac
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
mkdir -p "$WORK/decoy" "$WORK/target"
printf 'decoy-ok\n' >"$WORK/decoy/index.html"
printf 'real-e2e-ok\n' >"$WORK/target/index.html"

OPENSSL_KEY="$NATIVE_WORK/key.pem"
OPENSSL_CERT="$NATIVE_WORK/cert.pem"
if command -v cygpath >/dev/null 2>&1; then
  OPENSSL_KEY=$(cygpath -w "$OPENSSL_KEY")
  OPENSSL_CERT=$(cygpath -w "$OPENSSL_CERT")
fi
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
	-subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign' \
  -addext 'extendedKeyUsage=serverAuth' \
	-keyout "$OPENSSL_KEY" -out "$OPENSSL_CERT" >/dev/null 2>&1

cat >"$NATIVE_WORK/server.yaml" <<EOF
listen: 127.0.0.1:18443
certs:
  - sni: localhost
    cert: '$NATIVE_WORK/cert.pem'
    key: '$NATIVE_WORK/key.pem'
users:
  - uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4
    rate: 100mbps
decoy_root: '$NATIVE_WORK/decoy'
limits:
  handshakes_per_ip: 20/s
  max_streams_per_user: 256
shaping:
  padding: adaptive
  cover: lite
EOF

"$GO" build -o "$WORK/sw-server$SUFFIX" ./cmd/sw-server
"$GO" build -o "$WORK/sw-client$SUFFIX" ./cmd/sw-client
"$PYTHON" -m http.server 18080 --bind 127.0.0.1 --directory "$WORK/target" >"$WORK/http.log" 2>&1 &
PIDS+=("$!")
"$WORK/sw-server$SUFFIX" -config "$NATIVE_WORK/server.yaml" >"$WORK/server.log" 2>&1 &
PIDS+=("$!")
sleep 1
echo 'PASS server started (decoy HTTPS requires an HTTP/2 browser)'

for carrier in h2-tunnel raw-stream quic-stream quic-datagram; do
  cat >"$WORK/client.yaml" <<EOF
mode: fast
server: 127.0.0.1:18443
uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4
sni: localhost
profile: chrome_131
carrier: $carrier
shaping:
  padding: adaptive
  cover: lite
  session_rotate: off
cdn:
  ech: false
EOF
  "$WORK/sw-client$SUFFIX" -config "$WORK/client.yaml" -root-ca "$NATIVE_WORK/cert.pem" \
	-listen 127.0.0.1:11080 >"$WORK/client-$carrier.log" 2>&1 &
  client_pid=$!
  PIDS+=("$client_pid")
  result=$(curl --noproxy '' -fsS --retry 20 --retry-connrefused --retry-delay 1 \
    --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/)
  [ "$result" = 'real-e2e-ok' ]
  echo "PASS $carrier: SOCKS5 -> SW -> HTTP"
  kill "$client_pid" 2>/dev/null || true
  wait "$client_pid" 2>/dev/null || true
done

echo 'ALL REAL SMOKE TESTS PASSED'
echo "Logs: $WORK"
