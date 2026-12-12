# Deployment

For an existing Remnawave installation, use the
[Russian interactive installer guide](INSTALLER_RU.md).
The standalone Android VPN app is developed on the
[android-app branch](https://github.com/ShadowStorm174/VLESS-SW/tree/android-app).
The server installer builds only SW server binaries. The Android app imports
the user's existing Remnawave subscription URL; the installer publishes a
separate SW Host in that subscription.

## Install from source on Linux

From a checked out repository, run `sudo bash ./scripts/install.sh`. To fetch an
interactive installer from GitHub first, run `bash scripts/bootstrap-deploy.sh`.
It asks for the repository URL, clones the source, then starts the interactive
setup. The installer
builds `sw-server`, installs the systemd unit, creates the service account and
directories, and copies the example config only when no config exists yet. Edit
`/etc/vless-sw/server.yaml` to set the certificate paths and user UUID, and put
decoy site files in `/var/www/decoy` before enabling the unit:

```sh
sudo systemctl enable --now vless-sw
```

The installer does not obtain certificates, create users, or replace an
existing config.

## Outbound routing

`outbound: freedom` (the default) dials destinations directly. Set
`outbound: blackhole` to drop all TCP and UDP streams. For ordered fallback,
configure `outbound_chain` with `freedom`, `blackhole`, or an `sw` hop that
references a validated client YAML. The SW outbound supports TCP; UDP datagrams
use the configured chain's UDP-capable handlers (for example `freedom`).

## Docker

Build the server image from the repository root:

```sh
docker build -t vless-sw:local .
```

Prepare a server YAML and decoy directory, then run with TCP and UDP port 443
published. Mount the configuration, certificate/key and decoy content read-only:

```sh
docker run --name vless-sw --restart unless-stopped \
  -p 443:443/tcp -p 443:443/udp \
  --cap-add NET_BIND_SERVICE \
  -v /etc/vless-sw/server.yaml:/etc/vless-sw/server.yaml:ro \
  -v /etc/letsencrypt/live/decoy.example:/etc/letsencrypt/live/decoy.example:ro \
  -v /var/www/decoy:/var/www/decoy:ro \
  vless-sw:local
```

The paths in the YAML must match the paths visible inside the container. The
image runs as the `nonroot` user, so grant it `NET_BIND_SERVICE` to bind port
443.

## systemd

Install the binary at `/usr/local/bin/sw-server`, create a `vless-sw` service
user, and place the server configuration, certificate files, and decoy files
at the paths in `configs/server.example.yaml`. Install
`deploy/vless-sw.service` into `/etc/systemd/system/`, then run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vless-sw
sudo systemctl status vless-sw
```

The unit grants only `CAP_NET_BIND_SERVICE` for the privileged port and marks
the configuration and decoy directories read-only. Adjust those paths in the
unit and YAML if the host uses a different layout.

For guided setup of SNI, listen address, certificate/key paths, decoy directory,
UUID and rate limit, run `sudo bash scripts/deploy-interactive.sh` from the
repository checkout. It validates the server configuration before asking
whether to enable the service.

## Optional nginx stream proxy

`deploy/nginx-stream.conf` is a TCP TLS passthrough and UDP proxy example. It
keeps the original TLS connection intact; SW continues to terminate TLS and
serve the decoy site. Include the `server` and `upstream` blocks inside nginx's
top-level `stream { }` context, and set the SW config `listen` value to
`127.0.0.1:8443` so nginx can own public port 443. The QUIC UDP listener is
forwarded to the same backend port. The sample assumes nginx was built with
stream and UDP proxy support; validate the installed nginx configuration with
`nginx -t` before reloading it.

## Local VLESS_RAW adapter

`sw-client` can expose a local TCP endpoint that accepts standard VLESS
requests and carries them over the connected SW tunnel:

```sh
sw-client -config client.yaml -vless-listen 127.0.0.1:1081
```

Point a VLESS client or Xray outbound at `127.0.0.1:1081`; an example Xray
configuration is in `configs/xray-local-vless.example.json`. This local link
uses plaintext VLESS over loopback, so keep the listener bound to `127.0.0.1`.
The VLESS request UUID must match the UUID
in `client.yaml`; this is required because the SW server verifies the identity
inside each VLESS_RAW request against the authenticated SW session. The bridge
supports TCP streams and VLESS UDP-over-TCP packet framing mapped to SW UDP
datagrams. The existing SOCKS5 listener remains the default when
`-vless-listen` is omitted.

## Remnawave

For routing Remnawave Node traffic through VLESS-SW, use the local VLESS_RAW
bridge as an Xray VLESS outbound. See [`REMNAWAVE.md`](REMNAWAVE.md) and merge
the example outbound/routing rule into a cloned Config Profile. This is an
Xray bridge, not a native VLESS-SW protocol implementation in the panel.

## Troubleshooting

- Validate server YAML and referenced files with `sw-server -config /etc/vless-sw/server.yaml -check`.
- Check service logs with `journalctl -u vless-sw -e`; common startup failures are unreadable certificate files or a missing decoy directory.
- If nginx owns public port 443, confirm the SW backend listens only on `127.0.0.1:8443` and that both TCP and UDP proxy listeners are enabled.
- For a local client, use `sw-client -config client.yaml -check` before starting SOCKS5 or `-vless-listen` mode.
- Confirm the VLESS_RAW request UUID matches the client UUID; mismatches are rejected by the authenticated SW server.
- For VLESS bridge UDP, check that the client reaches the local adapter over TCP and that the SW server's outbound permits UDP. The separate `dispatch.SWOutbound` chain hop still supports TCP only.

## External decoy probe

From a machine outside the server, run:

```sh
bash scripts/probe-decoy.sh decoy.example <server-ip>
```

The script requires curl with HTTP/2 support, verifies the TLS certificate,
requests the HTTPS decoy, and runs an optional nmap TLS cipher probe when nmap is installed. Set
`SW_CA=/path/to/ca.pem` for a private CA, `SW_PORT` for a nonstandard listener,
`SW_PATH` for a decoy path, `SW_EXPECT` for a required body marker, or `SW_CURL`
to select a particular curl binary. These checks do not establish resistance to
all active fingerprinting or DPI systems.

