# Remnawave → INCY → SW (Android test)

For complete deployment instructions in Russian, see
[REMNAWAVE_INCY_RU.md](REMNAWAVE_INCY_RU.md).

INCY imports the Remnawave **Xray JSON** subscription. The `NL · SW` host is a
VLESS/TCP/TLS outbound to `127.0.0.1:19082`. A local `sw-client` process
accepts that connection, checks the user's panel VLESS UUID, and carries it
through the authenticated SW tunnel to the server. INCY does not implement SW
as a native transport.

The host belongs to a dedicated internal squad assigned only to the Samsung
test user. Its Xray JSON mapper removes the inherited `xtls-rprx-vision` flow,
which cannot be used with the local TLS connection. It also removes the
inherited uTLS fingerprint. The host pins the SHA-256 fingerprint of an
ECDSA P-256 certificate generated for `localhost` and is excluded from
non-JSON subscription formats. Recent Xray versions reject `allowInsecure`.

The Samsung SW server uses a separate UUID and port. The panel VLESS UUID is
accepted only by the local adapter and translated to the SW UUID; neither UUID
is stored in the repository. On the server, `remnawave-sw-sync.py` polls the
panel database every five seconds. When the user is not `ACTIVE`, it removes
the SW UUID from the isolated server configuration and stops that service,
closing established sessions. Restoring `ACTIVE` restores the UUID and starts
the service. Other Remnawave users and the original SW test service are not
changed by this status sync.

## Android sidecar

Build an Android ARM64 binary:

```sh
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o sw-client ./cmd/sw-client
```

Place `sw-client`, `client.yaml`, a local ECDSA P-256 certificate and key, and
the server CA certificate in an
executable location on the device. The client config needs `local_vless_uuid`
(the panel user's VLESS UUID), `uuid` (the separate SW UUID), the SW server IP
and port, and the certificate SNI. Start it with the physical network
interface to avoid the INCY VPN routing the SW tunnel back into itself:

```sh
sw-client -config client.yaml -root-ca server.pem \
  -bind-interface wlan0 -vless-listen 127.0.0.1:19082 \
  -vless-tls-cert local-cert.pem -vless-tls-key local-key.pem
```

Use `rmnet_data0` on the tested cellular connection. The interface name can
vary by device. This ADB sidecar is a test arrangement: it needs restarting
after a network interface change, phone reboot, or access restoration. A
persistent Android application would need its own lifecycle management.

## Verified on 2026-12-10

- Android INCY 4.0.3 displayed and connected to `NL · SW` from the Samsung
  subscription after the local TLS certificate was pinned.
- TCP and UDP echo requests through the Android sidecar reached the isolated
  server targets. An Xray 26.11.9 client using the pinned local certificate
  reached the SW test target with HTTP 200.
- INCY using the pinned TLS host returned HTTP 200 for YouTube on Wi-Fi.
  The full INCY path over cellular remains to be verified separately.
- Disabling Samsung in Remnawave removed the SW UUID and stopped the isolated
  service within five seconds. Re-enabling restored the service.
