#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo bash scripts/deploy-interactive.sh" >&2
  exit 1
fi

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
config_dir=/etc/vless-sw
decoy_dir=/var/www/decoy
unit_path=/etc/systemd/system/vless-sw.service

read -rp "SNI hostname covered by the certificate (e.g. www.example.com): " sni
[[ "$sni" =~ ^[A-Za-z0-9.-]+$ && "$sni" == *.* && "$sni" != .* && "$sni" != *..* ]] || { echo "Invalid SNI hostname" >&2; exit 2; }
read -rp "Listen address [0.0.0.0:443]: " listen
listen=${listen:-0.0.0.0:443}
if [[ "$listen" =~ ^\[[0-9A-Fa-f:]+\]:([0-9]{1,5})$ ]]; then
  port=${BASH_REMATCH[1]}
elif [[ "$listen" =~ ^[^:]+:([0-9]{1,5})$ ]]; then
  port=${BASH_REMATCH[1]}
else
  echo "Use host:port or [IPv6]:port" >&2; exit 2
fi
((port >= 1 && port <= 65535)) || { echo "Port out of range" >&2; exit 2; }
read -rp "Path to TLS certificate/fullchain PEM: " cert_src
read -rp "Path to TLS private key PEM: " key_src
[[ -r "$cert_src" && -r "$key_src" ]] || { echo "Certificate or private key is unreadable" >&2; exit 2; }
read -rp "Decoy website directory [${decoy_dir}]: " decoy_src
decoy_src=${decoy_src:-$decoy_dir}
[[ -d "$decoy_src" ]] || { echo "Decoy directory does not exist" >&2; exit 2; }
read -rp "Client UUID (blank = generate): " uuid
if [[ -z "$uuid" ]]; then
  uuid=$(cat /proc/sys/kernel/random/uuid)
fi
[[ "$uuid" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { echo "Invalid UUID" >&2; exit 2; }
read -rp "Per-user rate limit [100mbps]: " rate
rate=${rate:-100mbps}
[[ "$rate" =~ ^[0-9]+(kbps|mbps|gbps)$ ]] || { echo "Use e.g. 20mbps" >&2; exit 2; }

if [[ -e "$config_dir/server.yaml" ]]; then
  read -rp "$config_dir/server.yaml exists. Back it up and replace it? [y/N] " replace
  [[ "$replace" == [yY] ]] || { echo "Cancelled; existing configuration was preserved."; exit 0; }
  cp -a "$config_dir/server.yaml" "$config_dir/server.yaml.backup.$(date +%Y%m%d-%H%M%S)"
fi

if command -v ss >/dev/null 2>&1 && ss -H -ltnu "sport = :$port" | grep -q .; then
  echo "Port $port already has a TCP or UDP listener; choose another listen address." >&2
  exit 2
fi
command -v go >/dev/null 2>&1 || { echo "Go is required to build sw-server" >&2; exit 1; }

getent group vless-sw >/dev/null || groupadd --system vless-sw
getent passwd vless-sw >/dev/null || useradd --system --gid vless-sw --home-dir /nonexistent --shell /usr/sbin/nologin vless-sw
install -d -o root -g vless-sw -m 0750 "$config_dir"
install -d -o vless-sw -g vless-sw -m 0750 "$decoy_dir"
if [[ "$decoy_src" != "$decoy_dir" ]]; then
  cp -a "$decoy_src"/. "$decoy_dir"/
fi
chown -R vless-sw:vless-sw "$decoy_dir"
install -o root -g vless-sw -m 0640 "$cert_src" "$config_dir/fullchain.pem"
install -o root -g vless-sw -m 0640 "$key_src" "$config_dir/privkey.pem"

tmp_bin=$(mktemp)
trap 'rm -f "$tmp_bin"' EXIT
(cd "$repo_dir" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$tmp_bin" ./cmd/sw-server)
install -o root -g root -m 0755 "$tmp_bin" /usr/local/bin/sw-server
cat >"$config_dir/server.yaml" <<EOF
listen: "$listen"
outbound: freedom
certs:
  - sni: "$sni"
    cert: "$config_dir/fullchain.pem"
    key: "$config_dir/privkey.pem"
users:
  - uuid: "$uuid"
    rate: "$rate"
decoy_root: "$decoy_dir"
limits:
  handshakes_per_ip: 5/s
  max_streams_per_user: 256
shaping:
  padding: adaptive
  cover: lite
ticket_epoch: 0
EOF
chown root:vless-sw "$config_dir/server.yaml"
chmod 0640 "$config_dir/server.yaml"
install -o root -g root -m 0644 "$repo_dir/deploy/vless-sw.service" "$unit_path"
/usr/local/bin/sw-server -config "$config_dir/server.yaml" -check
systemctl daemon-reload

echo
echo "Configuration validated. SNI=$sni listen=$listen UUID=$uuid"
echo "Open both TCP/$port and UDP/$port in the host firewall and provider firewall if QUIC is wanted."
read -rp "Enable and start vless-sw now? [y/N] " start_now
if [[ "$start_now" == [yY] ]]; then
  systemctl enable --now vless-sw
  systemctl --no-pager --full status vless-sw
else
  echo "Installed but not started. Start with: systemctl enable --now vless-sw"
fi
echo "Client setup: server=<public-host>:$port, sni=$sni, uuid=$uuid. Use carrier h2-tunnel first; QUIC requires UDP/$port."
