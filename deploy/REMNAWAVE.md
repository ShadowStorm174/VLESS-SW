# Remnawave integration (Xray outbound bridge)

Remnawave runs Xray on its Node. Xray does not implement VLESS-SW natively, so
use the supported local VLESS_RAW adapter as a bridge:

```text
Remnawave user -> Xray inbound -> Xray VLESS outbound -> sw-client adapter
               -> VLESS-SW tunnel -> VLESS-SW server
```

This makes traffic from a selected Remnawave inbound use VLESS-SW for egress.
It does not add a native VLESS-SW subscription protocol or inbound to the
Remnawave panel; Remnawave continues managing its regular Xray users.

## Setup outline

1. Deploy the VLESS-SW server and create a dedicated SW UUID for the Remnawave
   Node. Copy its client YAML and CA to that Node host.
2. Run `sw-client -config /etc/vless-sw/client.yaml -vless-listen 127.0.0.1:1081`
   beside the Remnawave Node. Keep this adapter loopback-only and under a
   dedicated service account. If Node runs in Docker, put the adapter in the
   same network namespace or connect them on a private Docker network; do not
   publish port 1081 to the Internet.
3. In Remnawave, clone the Node's Config Profile. Preserve its generated
   inbounds and merge the outbound and routing rule from
   `configs/remnawave-sw-outbound.example.json`. Replace the UUID with the
   UUID in the SW client config and the inbound tag with the exact tag from the
   profile. Select this profile for the Node and enable the desired inbound.
4. Validate the final Xray configuration through the Remnawave Config Profile
   editor before applying it. First test with one user or a dedicated inbound.

By default, the VLESS adapter UUID must match the SW client UUID because the
server checks the identity carried in each VLESS_RAW request. Set
`local_vless_uuid` in the SW client config to accept a separate panel VLESS
UUID locally and translate it to the SW client UUID. The local adapter maps both
VLESS TCP streams and length-prefixed VLESS UDP packets to SW streams and UDP
datagrams. This validates transport compatibility; the actual Remnawave Node
profile and the target application's packet encoding still need an end-to-end
check before routing live user traffic.

## INCY / Xray-compatible client test

INCY can test the SW carrier through its Xray-compatible VLESS bridge; it does
not speak the SW wire protocol natively. Start `sw-client` with
`-vless-listen 127.0.0.1:1081`, then import
`configs/xray-local-vless.example.json` as a raw Xray JSON configuration in
INCY. Keep the example's VLESS UUID identical to the SW client UUID unless
`local_vless_uuid` is configured. The JSON
creates a loopback SOCKS inbound at `127.0.0.1:1080` and sends its TCP and UDP
proxy requests to the adapter. Keep both listeners on loopback.

This test checks the INCY/Xray-to-adapter path and the SW carrier. For the
Samsung test host delivered through a Remnawave subscription, see
[Remnawave → INCY → SW](remnawave-incy.md).

Remnawave documentation describes a Config Profile as a full Xray configuration
template where inbounds and other Xray settings can be edited. Check the
current docs for the installed panel version before applying a profile:
[Config Profiles](https://docs.rw/learn-en/config-profiles/).
