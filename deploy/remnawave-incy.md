# Remnawave → INCY → SW (Android test)

INCY imports the Remnawave **Xray JSON** subscription. The `NL · SW` host is a
plain VLESS/TCP outbound to `127.0.0.1:19082`. A local `sw-client` process
accepts that connection, checks the user's panel VLESS UUID, and carries it
through the authenticated SW tunnel to the server. INCY does not implement SW
as a native transport.

The host belongs to a dedicated internal squad assigned only to the Samsung
test user. Its Xray JSON mapper removes the inherited `xtls-rprx-vision` flow,
which cannot be used with the local plaintext VLESS connection. The host is
excluded from non-JSON subscription formats.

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

Place `sw-client`, `client.yaml`, and the server CA certificate in an
executable location on the device. The client config needs `local_vless_uuid`
(the panel user's VLESS UUID), `uuid` (the separate SW UUID), the SW server IP
and port, and the certificate SNI. Start it with the physical network
interface to avoid the INCY VPN routing the SW tunnel back into itself:

```sh
sw-client -config client.yaml -root-ca server.pem \
  -bind-interface wlan0 -vless-listen 127.0.0.1:19082
```

Use `rmnet_data0` on the tested cellular connection. The interface name can
vary by device. This ADB sidecar is a test arrangement: it needs restarting
after a network interface change, phone reboot, or access restoration. A
persistent Android application would need its own lifecycle management.

## Verified on 2026-12-10

- Android INCY 4.0.3 displayed and selected `NL · SW` from the Samsung subscription.
- TCP and UDP echo requests through the Android sidecar reached the isolated
  server targets.
- With the sidecar running, YouTube returned HTTP 200 on Wi-Fi and cellular.
  Stopping the sidecar caused the same request to fail; restarting it restored
  HTTP 200.
- Disabling Samsung in Remnawave removed SW access within five seconds.
  The phone request then failed. Re-enabling Samsung and restarting the
  sidecar restored HTTP 200.
