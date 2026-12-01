#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "run this installer as root (sudo $0)" >&2
  exit 1
fi

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin_path=/usr/local/bin/sw-server
config_dir=/etc/vless-sw
decoy_dir=/var/www/decoy
unit_path=/etc/systemd/system/vless-sw.service

if ! command -v go >/dev/null 2>&1; then
  echo "Go is required to build sw-server from source" >&2
  exit 1
fi

install -d -m 0750 "$config_dir"
if ! getent group vless-sw >/dev/null; then
  groupadd --system vless-sw
fi
if ! getent passwd vless-sw >/dev/null; then
  useradd --system --gid vless-sw --home-dir /nonexistent --shell /usr/sbin/nologin vless-sw
fi
install -d -o vless-sw -g vless-sw -m 0750 "$decoy_dir"

tmp_bin=$(mktemp)
trap 'rm -f "$tmp_bin"' EXIT
(cd "$repo_dir" && go build -trimpath -ldflags='-s -w' -o "$tmp_bin" ./cmd/sw-server)
install -o root -g root -m 0755 "$tmp_bin" "$bin_path"
install -o root -g root -m 0644 "$repo_dir/deploy/vless-sw.service" "$unit_path"

if [[ ! -e "$config_dir/server.yaml" ]]; then
  install -o root -g vless-sw -m 0640 "$repo_dir/configs/server.example.yaml" "$config_dir/server.yaml"
  echo "Created $config_dir/server.yaml; edit certificate, user, and decoy paths before starting the service."
else
  echo "Keeping existing $config_dir/server.yaml"
fi

systemctl daemon-reload
echo "Installed sw-server. Configure $config_dir/server.yaml and populate $decoy_dir, then run: systemctl enable --now vless-sw"
