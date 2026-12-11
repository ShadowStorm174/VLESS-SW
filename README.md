# VLESS-SW — Secure Wrapper Transport

VLESS-SW is a Go transport wrapper with authenticated sessions, rotating ratchet
keys, TCP and UDP carriers, and a local SOCKS5/VLESS adapter. It includes a
server, client, deployment helpers, protocol tests, and an Xray bridge example
for Remnawave.

## Quick start

Requirements: Go 1.26 or newer for building from source. On Linux, Git and
systemd are used by the guided installer.

Run the full local test and cross-build suite on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test-all.ps1
```

Or run it from `scripts\run-tests.bat`. Start a local server/client with the
sample files in `configs/`; replace the example UUID and TLS certificate paths
before exposing a listener.

## Guided Linux deployment

From a checkout, run:

```sh
sudo bash scripts/deploy-interactive.sh
```

It asks for the SNI/domain, listen address and port, TLS certificate and key,
decoy site directory, client UUID, and rate limit; it validates the resulting
server configuration before offering to start the service.

To bootstrap directly from GitHub without a pre-existing checkout:

```sh
curl -fsSL https://raw.githubusercontent.com/ShadowStorm174/VLESS-SW/main/scripts/bootstrap-deploy.sh | bash
```

The bootstrap script clones the repository and launches the guided installer.
See [`deploy/README.md`](deploy/README.md) for Docker, systemd, nginx stream,
and VLESS adapter details.

## Remnawave / Xray bridge

Для существующего сервера Remnawave: [интерактивный установщик SW и
приложение-компаньон на Kotlin](deploy/INSTALLER_RU.md). Команда `swctl`
создаёт отдельную службу и личный пакет Android.

Русская пошаговая инструкция для хоста `NL · SW` в подписке Remnawave и
INCY на Android: [развёртывание Remnawave + INCY](deploy/REMNAWAVE_INCY_RU.md).

Remnawave does not load a native VLESS-SW protocol implementation. Run
`sw-client` beside the Remnawave Node with its VLESS adapter bound to loopback,
then route a selected Xray inbound to that adapter. See
[`deploy/REMNAWAVE.md`](deploy/REMNAWAVE.md) and
[`configs/remnawave-sw-outbound.example.json`](configs/remnawave-sw-outbound.example.json).

## Tests and reports

- `scripts/test-all.ps1` — Go tests, race checks, vet, and cross-compilation.
- `scripts/run-vps-tests.ps1` — long-running TCP and UDP transport checks
  against a configured test server.
- `scripts/run-tests.bat` — Windows entry point for the local suite.
- [`ОТЧЁТ-М0-М7.md`](ОТЧЁТ-М0-М7.md) and [`DPI-UDP-TEST.md`](DPI-UDP-TEST.md) —
  implementation and transport test notes.

See [`VLESS-SW-архитектура-и-план.md`](VLESS-SW-архитектура-и-план.md) for the
protocol design and [`CHANGELOG.md`](CHANGELOG.md) for project changes.
