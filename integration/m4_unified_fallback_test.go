package integration_test

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"

	unified "vless-sw/client"
	"vless-sw/config"
)

func TestUnifiedQUICFallbackToH2(t *testing.T) {
	environment := newEnvironment(t)
	cfg := environment.clientConfig(config.CarrierQUICStream)
	cfg.Fallbacks = []config.Fallback{{SNI: "localhost", Carrier: config.CarrierH2Tunnel}}
	client, err := unified.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &tls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	client.UTLSConfig = &utls.Config{RootCAs: environment.roots}
	client.QUICConfig = &quicgo.Config{HandshakeIdleTimeout: 150 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tunnel, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	assertTCPEcho(t, tunnel, environment.echo, []byte("quic-to-h2-fallback"))
}
