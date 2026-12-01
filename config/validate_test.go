package config

import (
	"strings"
	"testing"
)

func TestParseBitRate(t *testing.T) {
	for input, expected := range map[string]int64{
		"8000bps": 8_000,
		"2kbps":   2_000,
		"30mbps":  30_000_000,
		"1.5gbps": 1_500_000_000,
	} {
		actual, err := ParseBitRate(input)
		if err != nil || actual != expected {
			t.Errorf("ParseBitRate(%q) = %d, %v; want %d", input, actual, err, expected)
		}
	}
	for _, input := range []string{"", "0mbps", "-1mbps", "fast", "10MB"} {
		if _, err := ParseBitRate(input); err == nil {
			t.Errorf("ParseBitRate(%q) accepted invalid input", input)
		}
	}
}

func TestServerRejectsInvalidUserRate(t *testing.T) {
	_, err := DecodeServer(strings.NewReader(`
certs:
  - {sni: decoy.example, cert: cert.pem, key: key.pem}
users:
  - {uuid: 3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4, rate: unlimited}
decoy_root: /var/www/decoy
`))
	if err == nil {
		t.Fatal("invalid user rate was accepted")
	}
}
