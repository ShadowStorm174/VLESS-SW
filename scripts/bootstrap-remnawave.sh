#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo 'Запустите от root: sudo bash bootstrap-remnawave.sh' >&2
  exit 1
fi

repo=https://github.com/ShadowStorm174/VLESS-SW.git
target=/opt/vless-sw
command -v git >/dev/null || { echo 'Требуется git' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'Требуется python3' >&2; exit 1; }
command -v docker >/dev/null || { echo 'Требуется Docker (для Remnawave и сборки)' >&2; exit 1; }

if [[ -e "$target" && ! -d "$target/.git" ]]; then
  echo "$target уже существует и не является клоном Git. Ничего не меняю." >&2
  exit 1
fi
if [[ -d "$target/.git" ]]; then
  if [[ -n $(git -C "$target" status --porcelain) ]]; then
    echo "$target содержит локальные изменения. Обновите вручную." >&2
    exit 1
  fi
  git -C "$target" pull --ff-only
else
  git clone --depth 1 "$repo" "$target"
fi

cat >/usr/local/bin/swctl <<'EOF'
#!/usr/bin/env bash
exec python3 /opt/vless-sw/scripts/sw-manager.py "$@"
EOF
chmod 0755 /usr/local/bin/swctl
exec /usr/local/bin/swctl "$@"
