#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "usage: $0 <server-host> <server-port> <root-ca.pem> [target-url]" >&2
  exit 2
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
CURL=${SW_CURL:-curl}
HOST=$1
PORT=$2
CA=$3
TARGET=${4:-http://127.0.0.1:38444/}
UUID=${SW_UUID:-3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4}
SNI=${SW_SNI:-localhost}
WORK=$(mktemp -d "$ROOT/.smoke-real/client.XXXXXX")
SUFFIX=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SUFFIX=.exe ;; esac
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

go build -trimpath -ldflags='-s -w' -o "$WORK/sw-client$SUFFIX" ./cmd/sw-client

index=0
for carrier in h2-tunnel raw-stream quic-stream quic-datagram; do
  listen_port=$((11181 + index))
  config="$WORK/client-$carrier.yaml"
  cat >"$config" <<EOF
mode: fast
server: $HOST:$PORT
uuid: $UUID
sni: $SNI
profile: chrome_131
carrier: $carrier
shaping:
  padding: adaptive
  cover: lite
  session_rotate: off
cdn:
  ech: false
EOF
  "$WORK/sw-client$SUFFIX" -config "$config" -root-ca "$CA" \
    -listen "127.0.0.1:$listen_port" >"$WORK/client-$carrier.log" 2>&1 &
  pid=$!
  PIDS+=("$pid")
  result=$("$CURL" --noproxy '' --fail --silent --show-error --retry 8 \
    --retry-connrefused --retry-delay 1 --socks5-hostname "127.0.0.1:$listen_port" "$TARGET")
  if [[ "$result" != "remote-e2e-ok" ]]; then
    echo "unexpected target response for $carrier: $result" >&2
    exit 1
  fi
  echo "PASS remote $carrier: SOCKS5 -> SW -> target"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  index=$((index + 1))
done

echo "ALL REMOTE CARRIER TESTS PASSED"
echo "Client logs: $WORK"
