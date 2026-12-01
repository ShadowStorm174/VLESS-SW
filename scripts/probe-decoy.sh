#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 <sni-host> [connect-ip]" >&2
  echo "env: SW_PORT (default 443), SW_PATH (default /), SW_EXPECT (optional body marker)" >&2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
  exit 2
fi

host=$1
ip=${2:-$host}
port=${SW_PORT:-443}
path=${SW_PATH:-/}
CURL=${SW_CURL:-curl}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if ! command -v "$CURL" >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 1
fi
if ! "$CURL" --version | tail -n 1 | grep -qw HTTP2; then
  echo "curl must be built with HTTP/2 support to probe the decoy endpoint" >&2
  exit 1
fi

echo "[1/3] TLS handshake and certificate verification"
tls_args=(-connect "${ip}:${port}" -servername "$host" -verify_return_error -brief)
if [[ -n ${SW_CA:-} ]]; then
  tls_args+=(-CAfile "$SW_CA")
fi
openssl s_client "${tls_args[@]}" </dev/null >"$tmp/tls.txt" 2>&1 || {
  cat "$tmp/tls.txt" >&2
  exit 1
}
grep -q "Verification: OK" "$tmp/tls.txt" || {
  cat "$tmp/tls.txt" >&2
  echo "certificate verification did not succeed" >&2
  exit 1
}

echo "[2/3] HTTPS decoy response"
curl_args=(--silent --show-error --fail-with-body --http2)
if [[ -n ${SW_CA:-} ]]; then
  curl_args+=(--cacert "$SW_CA")
fi
"$CURL" "${curl_args[@]}" \
  --resolve "${host}:${port}:${ip}" \
  --dump-header "$tmp/headers.txt" \
  --output "$tmp/body.html" \
  "https://${host}:${port}${path}"
head -n 1 "$tmp/headers.txt"
if [[ -n ${SW_EXPECT:-} ]] && ! grep -Fq -- "$SW_EXPECT" "$tmp/body.html"; then
  echo "expected decoy marker was not found: $SW_EXPECT" >&2
  exit 1
fi

echo "[3/3] Optional nmap TLS probe"
if command -v nmap >/dev/null 2>&1; then
  nmap -Pn -n -p "$port" --script ssl-enum-ciphers --script-args "tls.servername=${host}" "$ip"
else
  echo "nmap unavailable; skipped"
fi
