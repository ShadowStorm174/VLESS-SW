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

func TestH2HandshakeReplayIsRejected(t *testing.T) {
	environment := newEnvironment(t)
	client, err := tlstcp.NewClient(environment.clientConfig(config.CarrierH2Tunnel))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	fixedRandom := bytes.Repeat([]byte{0x24}, 48)
	client.Handshake.Rand = bytes.NewReader(fixedRandom)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tunnel, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	client.Handshake.Rand = bytes.NewReader(fixedRandom)
	if replayed, err := client.Connect(ctx); err == nil {
		replayed.Close()
		t.Fatal("replayed h2 ClientHello established a tunnel")
	}
}

func TestRevokedTicketFallsBackToFullHandshakeOnRetry(t *testing.T) {
	environment := newEnvironment(t)
	client, err := tlstcp.NewClient(environment.clientConfig(config.CarrierRawStream))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	environment.server.Tickets.SetEpoch(2)
	if rejected, err := client.Connect(ctx); err == nil {
		rejected.Close()
		t.Fatal("revoked ticket established a tunnel")
	}
	if len(client.Handshake.Ticket) != 0 {
		t.Fatal("rejected ticket was not cleared")
	}
	recovered, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("full handshake retry failed: %v", err)
	}
	defer recovered.Close()
	if len(client.Handshake.Ticket) == 0 {
		t.Fatal("full handshake retry did not issue a fresh ticket")
	}
	assertTCPEcho(t, recovered, environment.echo, []byte("recovered"))
}
