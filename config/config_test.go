package config

import (
	"strings"
	"testing"
)

func TestDecodeClient(t *testing.T) {
	cfg, err := DecodeClient(strings.NewReader(`
server: sw.example.com:443
uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4
sni: decoy.example
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Carrier != CarrierH2Tunnel || cfg.Shaping.Padding != "adaptive" || cfg.Shaping.Cover != "lite" {
		t.Fatalf("defaults not applied: %#v", cfg)
	}
}

func TestDecodeRejectsUnknownField(t *testing.T) {
	_, err := DecodeClient(strings.NewReader("server: sw.example.com:443\nunknown: true\n"))
	if err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestDecodeServer(t *testing.T) {
	cfg, err := DecodeServer(strings.NewReader(`
certs:
  - {sni: decoy.example, cert: cert.pem, key: key.pem}
users:
  - {uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4}
decoy_root: /var/www/decoy
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":443" || cfg.Limits.MaxStreamsPerUser != 256 {
		t.Fatalf("server defaults not applied: %#v", cfg)
	}
}

func TestDecodeServerOutboundChain(t *testing.T) {
	cfg, err := DecodeServer(strings.NewReader(`
certs:
  - {sni: decoy.example, cert: cert.pem, key: key.pem}
users:
  - {uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4}
decoy_root: /var/www/decoy
outbound_chain:
  - {type: freedom}
  - {type: sw, client_config: /etc/vless-sw/upstream.yaml}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OutboundChain) != 2 || cfg.OutboundChain[1].ClientConfig != "/etc/vless-sw/upstream.yaml" {
		t.Fatalf("outbound chain not decoded: %#v", cfg.OutboundChain)
	}
}

func TestDecodeServerRejectsInvalidOutboundChain(t *testing.T) {
	_, err := DecodeServer(strings.NewReader(`
certs:
  - {sni: decoy.example, cert: cert.pem, key: key.pem}
users:
  - {uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4}
decoy_root: /var/www/decoy
outbound_chain:
  - {type: sw}
`))
	if err == nil {
		t.Fatal("SW outbound without client_config was accepted")
	}
}
