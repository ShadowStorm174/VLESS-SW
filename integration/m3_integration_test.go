package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	quiccarrier "vless-sw/carrier/quic"
	"vless-sw/config"
	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

type openedTunnel interface {
	Open(frame.Address) (*mux.Stream, error)
	Close() error
}

func (e *testEnvironment) startQUIC(t *testing.T) {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := e.server.ListenQUIC(packet)
	if err != nil {
		t.Fatal(err)
	}
	e.address = listener.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- e.server.ServeQUIC(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case err := <-result:
			if err != nil {
				t.Errorf("QUIC Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("QUIC Serve did not stop")
		}
	})
}

func (e *testEnvironment) connectQUIC(t *testing.T, carrier string) *quiccarrier.Tunnel {
	t.Helper()
	e.startQUIC(t)
	client, err := quiccarrier.NewClient(e.clientConfig(carrier))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &tls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tunnel, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	return tunnel
}

func TestQUICTCPRelay(t *testing.T) {
	for _, carrier := range []string{config.CarrierQUICStream, config.CarrierQUICDatagram} {
		t.Run(carrier, func(t *testing.T) {
			environment := newEnvironment(t)
			tunnel := environment.connectQUIC(t, carrier)
			assertTCPEcho(t, tunnel, environment.echo, bytes.Repeat([]byte("quic-relay-"), 32))
		})
	}
}

func TestUDPRelayAcrossCarriers(t *testing.T) {
	for _, carrier := range []string{config.CarrierRawStream, config.CarrierQUICStream, config.CarrierQUICDatagram} {
		t.Run(carrier, func(t *testing.T) {
			environment := newEnvironment(t)
			var tunnel openedTunnel
			if carrier == config.CarrierRawStream {
				tunnel = environment.connect(t, carrier)
			} else {
				tunnel = environment.connectQUIC(t, carrier)
			}
			echo := listenUDPEcho(t)
			host, portText, _ := net.SplitHostPort(echo.LocalAddr().String())
			port, _ := strconv.Atoi(portText)
			stream, err := tunnel.Open(frame.Address{Command: frame.CommandUDP, Host: host, Port: uint16(port)})
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			for i := 0; i < 12; i++ {
				message := bytes.Repeat([]byte{byte(i + 1)}, 300+i*20)
				if err := stream.WriteDatagram(host, uint16(port), message); err != nil {
					t.Fatal(err)
				}
				type result struct {
					address frame.Address
					payload []byte
					err     error
				}
				readResult := make(chan result, 1)
				go func() {
					address, payload, err := stream.ReadDatagram()
					readResult <- result{address, payload, err}
				}()
				select {
				case got := <-readResult:
					if got.err != nil {
						t.Fatal(got.err)
					}
					if got.address.Host != host || got.address.Port != uint16(port) || !bytes.Equal(got.payload, message) {
						t.Fatalf("UDP echo %d differs: address=%v bytes=%d", i, got.address, len(got.payload))
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("UDP echo %d timed out", i)
				}
			}
		})
	}
}

func assertTCPEcho(t *testing.T, tunnel openedTunnel, target string, message []byte) {
	t.Helper()
	host, portText, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portText)
	stream, err := tunnel.Open(frame.Address{Command: frame.CommandTCP, Host: host, Port: uint16(port)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(message); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, message) {
		t.Fatalf("TCP echo differs: got %d bytes, want %d", len(response), len(message))
	}
}

func listenUDPEcho(t *testing.T) net.PacketConn {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, address, err := connection.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = connection.WriteTo(buffer[:n], address)
		}
	}()
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}
