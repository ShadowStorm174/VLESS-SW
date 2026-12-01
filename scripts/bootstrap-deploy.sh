#!/usr/bin/env bash
set -euo pipefail

default_repo=${VLESS_SW_REPO:-https://github.com/ShadowStorm174/VLESS-SW.git}
read -rp "Git repository URL [$default_repo]: " repo_url
repo_url=${repo_url:-$default_repo}
[[ "$repo_url" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?$ ]] || {
  echo "Use an HTTPS GitHub repository URL" >&2
  exit 2
}
command -v git >/dev/null 2>&1 || { echo "Install git first" >&2; exit 1; }
command -v sudo >/dev/null 2>&1 || { echo "Install sudo first" >&2; exit 1; }

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
git clone --depth 1 "$repo_url" "$tmp_dir/repository"
sudo bash "$tmp_dir/repository/scripts/deploy-interactive.sh"
