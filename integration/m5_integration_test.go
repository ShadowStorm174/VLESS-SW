package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	quiccarrier "vless-sw/carrier/quic"
	"vless-sw/carrier/tlstcp"
	"vless-sw/config"
	"vless-sw/sw/handshake"
)

func TestResumptionTicketRotationAcrossCarriers(t *testing.T) {
	for _, carrier := range []string{config.CarrierRawStream, config.CarrierH2Tunnel, config.CarrierQUICStream, config.CarrierQUICDatagram} {
		t.Run(carrier, func(t *testing.T) {
			environment := newEnvironment(t)
			if carrier == config.CarrierQUICStream || carrier == config.CarrierQUICDatagram {
				environment.startQUIC(t)
				client, err := quiccarrier.NewClient(environment.clientConfig(carrier))
				if err != nil {
					t.Fatal(err)
				}
				client.TLSConfig = &tls.Config{InsecureSkipVerify: true} // Test-only local certificate.
				connect := func() *quiccarrier.Tunnel {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					tunnel, err := client.Connect(ctx)
					if err != nil {
						t.Fatal(err)
					}
					return tunnel
				}
				first := connect()
				firstTicket := append([]byte(nil), client.Handshake.Ticket...)
				if len(firstTicket) == 0 {
					t.Fatal("server did not issue initial ticket")
				}
				assertTCPEcho(t, first, environment.echo, []byte("quic-initial"))
				_ = first.Close()
				second := connect()
				defer second.Close()
				if len(client.Handshake.Ticket) == 0 || bytes.Equal(firstTicket, client.Handshake.Ticket) {
					t.Fatal("resumption ticket was not rotated")
				}
				assertTCPEcho(t, second, environment.echo, []byte("quic-resumed"))
				return
			}
			client, err := tlstcp.NewClient(environment.clientConfig(carrier))
			if err != nil {
				t.Fatal(err)
			}
			client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
			connect := func() *tlstcp.Tunnel {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				tunnel, err := client.Connect(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return tunnel
			}
			first := connect()
			firstTicket := append([]byte(nil), client.Handshake.Ticket...)
			if len(firstTicket) == 0 {
				t.Fatal("server did not issue initial ticket")
			}
			assertTCPEcho(t, first, environment.echo, []byte("tcp-initial"))
			_ = first.Close()
			second := connect()
			defer second.Close()
			if len(client.Handshake.Ticket) == 0 || bytes.Equal(firstTicket, client.Handshake.Ticket) {
				t.Fatal("resumption ticket was not rotated")
			}
			assertTCPEcho(t, second, environment.echo, []byte("tcp-resumed"))
		})
	}
}

func TestRealHandshakeReplayIsRejected(t *testing.T) {
	environment := newEnvironment(t)
	client, err := tlstcp.NewClient(environment.clientConfig(config.CarrierRawStream))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	fixedRandom := bytes.Repeat([]byte{0x42}, 48)             // X25519 private key input + 16-byte nonce.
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
		t.Fatal("replayed ClientHello established a tunnel")
	}
}

func TestHandshakePerIPLimitClosesSilently(t *testing.T) {
	environment := newEnvironment(t)
	environment.server.HandshakeLimits = handshake.NewIPHandshakeLimiter(1)
	first := environment.connect(t, config.CarrierRawStream)
	defer first.Close()
	client, err := tlstcp.NewClient(environment.clientConfig(config.CarrierRawStream))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if limited, err := client.Connect(ctx); err == nil {
		limited.Close()
		t.Fatal("second immediate handshake exceeded the configured limit")
	}
}

func TestInvalidResumptionTicketRejected(t *testing.T) {
	environment := newEnvironment(t)
	client, err := tlstcp.NewClient(environment.clientConfig(config.CarrierH2Tunnel))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	client.Handshake.Ticket = bytes.Repeat([]byte{0xa5}, 44)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if tunnel, err := client.Connect(ctx); err == nil {
		tunnel.Close()
		t.Fatal("invalid resumption ticket established a tunnel")
	}
}
