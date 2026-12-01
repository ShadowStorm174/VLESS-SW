package integration_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"vless-sw/carrier/tlstcp"
	"vless-sw/config"
)

func TestFallbackSNIAndProfileRotation(t *testing.T) {
	environment := newEnvironment(t)
	cfg := environment.clientConfig(config.CarrierRawStream)
	cfg.SNI = "wrong.example"
	cfg.Profile = "rotate"
	cfg.Fallbacks = []config.Fallback{{SNI: "localhost", Carrier: config.CarrierRawStream}}
	client, err := tlstcp.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{RootCAs: environment.roots}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tunnel, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	assertTCPEcho(t, tunnel, environment.echo, bytes.Repeat([]byte("fallback-"), 16))
}
