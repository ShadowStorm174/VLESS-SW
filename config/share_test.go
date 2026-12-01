package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestShareLinkRoundTrip(t *testing.T) {
	client := Client{
		Server: "sw.example.com:443", UUID: testUUIDForConfig, SNI: "decoy.example",
		Profile: "rotate", Carrier: CarrierH2Tunnel,
		Shaping: Shaping{Padding: "adaptive", Cover: "aggressive"},
	}
	link, err := EncodeShareLink(client)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, SharePrefix) || strings.Contains(strings.TrimPrefix(link, SharePrefix), "=") {
		t.Fatalf("unexpected share link %q", link)
	}
	decoded, err := DecodeShareLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Server != client.Server || decoded.UUID != client.UUID || decoded.Profile != client.Profile || decoded.Shaping != client.Shaping {
		t.Fatalf("decoded client = %#v", decoded)
	}
}

func TestShareLinkRejectsInvalidPayload(t *testing.T) {
	for _, link := range []string{"https://example.com", SharePrefix + "!!!", SharePrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"server":"bad"}`))} {
		if _, err := DecodeShareLink(link); err == nil {
			t.Errorf("invalid link %q was accepted", link)
		}
	}
}
