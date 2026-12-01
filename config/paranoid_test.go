package config

import (
	"strings"
	"testing"
	"time"
)

func TestParanoidDefaults(t *testing.T) {
	cfg, err := DecodeClient(strings.NewReader(`
mode: paranoid
server: sw.example.com:443
uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4
sni: decoy.example
cdn: {provider: cloudflare, ech: false}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Carrier != CarrierH2Tunnel || cfg.Shaping.Cover != "aggressive" || cfg.Shaping.SessionRotate != "2-10m" || cfg.Shaping.RateCap != "30mbps" || cfg.Shaping.HeavyProfile != "video" {
		t.Fatalf("paranoid defaults = %#v", cfg)
	}
}

func TestParanoidRejectsUnsafeModes(t *testing.T) {
	for _, extra := range []string{
		"carrier: raw-stream\n",
		"shaping: {cover: lite}\n",
		"cdn: {provider: cloudflare, ech: true}\n",
		"fallbacks: [{sni: direct.example, carrier: quic-stream}]\ncdn: {provider: cloudflare}\n",
	} {
		_, err := DecodeClient(strings.NewReader("mode: paranoid\nserver: sw.example.com:443\nuuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4\nsni: decoy.example\n" + extra))
		if err == nil {
			t.Errorf("unsafe paranoid configuration accepted:\n%s", extra)
		}
	}
}

func TestParseDurationRange(t *testing.T) {
	minimum, maximum, err := ParseDurationRange("2-10m")
	if err != nil || minimum != 2*time.Minute || maximum != 10*time.Minute {
		t.Fatalf("range = %v/%v, %v", minimum, maximum, err)
	}
	for _, value := range []string{"", "10-2m", "zero", "0-10m", "1m-2m-3m"} {
		if _, _, err := ParseDurationRange(value); err == nil {
			t.Errorf("invalid range %q accepted", value)
		}
	}
}
