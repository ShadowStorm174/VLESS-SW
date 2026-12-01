package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"

	"vless-sw/carrier/tlstcp"
	"vless-sw/config"
	"vless-sw/front"
	"vless-sw/socks5"
	"vless-sw/sw/frame"
)

const testUUID = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"

type testEnvironment struct {
	address string
	echo    string
	server  *front.Server
	cancel  context.CancelFunc
	roots   *x509.CertPool
}

func newEnvironment(t *testing.T) *testEnvironment {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("decoy-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key := writeCertificate(t, root)
	certPEM, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to build test root pool")
	}
	echoListener := listenEcho(t)
	echoAddress := echoListener.Addr().String()
	serverListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Server{
		Listen:    serverListener.Addr().String(),
		Certs:     []config.Certificate{{SNI: "localhost", Cert: cert, Key: key}},
		Users:     []config.User{{UUID: testUUID}},
		DecoyRoot: root,
		Limits:    config.Limits{HandshakesPerIP: "5/s", MaxStreamsPerUser: 64},
	}
	server, err := front.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(ctx, serverListener) }()
	environment := &testEnvironment{address: serverListener.Addr().String(), echo: echoAddress, server: server, cancel: cancel, roots: roots}
	t.Cleanup(func() {
		cancel()
		_ = serverListener.Close()
		select {
		case err := <-serveResult:
			if err != nil {
				t.Errorf("front Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("front Serve did not stop")
		}
	})
	return environment
}

func (e *testEnvironment) clientConfig(carrier string) config.Client {
	return config.Client{
		Server:  e.address,
		UUID:    testUUID,
		SNI:     "localhost",
		Profile: "chrome_131",
		Carrier: carrier,
		Shaping: config.Shaping{Padding: "adaptive", Cover: "lite"},
	}
}

func (e *testEnvironment) connect(t *testing.T, carrier string) *tlstcp.Tunnel {
	t.Helper()
	client, err := tlstcp.NewClient(e.clientConfig(carrier))
	if err != nil {
		t.Fatal(err)
	}
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true} // Test-only local certificate.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tunnel, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	return tunnel
}

func TestTCPRelayThroughRawAndH2(t *testing.T) {
	for _, carrier := range []string{config.CarrierRawStream, config.CarrierH2Tunnel} {
		t.Run(carrier, func(t *testing.T) {
			environment := newEnvironment(t)
			tunnel := environment.connect(t, carrier)
			host, portText, err := net.SplitHostPort(environment.echo)
			if err != nil {
				t.Fatal(err)
			}
			port, _ := strconv.Atoi(portText)
			stream, err := tunnel.Open(frame.Address{Command: frame.CommandTCP, Host: host, Port: uint16(port)})
			if err != nil {
				t.Fatal(err)
			}
			message := bytes.Repeat([]byte("m2-network-relay-"), 4096)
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
				t.Fatalf("echo differs: got %d bytes, want %d", len(response), len(message))
			}
		})
	}
}

func TestDecoyHTTP2AndBadPost(t *testing.T) {
	environment := newEnvironment(t)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // Test-only local certificate.
		ForceAttemptHTTP2: true,
	}}
	baseURL := "https://" + environment.address
	response, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "decoy-ok" || response.ProtoMajor != 2 {
		t.Fatalf("decoy response: status=%s proto=%s body=%q err=%v", response.Status, response.Proto, body, err)
	}
	if len(response.Cookies()) == 0 {
		t.Fatal("decoy site did not set a web cookie")
	}
	response, err = client.Post(baseURL+"/api/v2/sync", "application/octet-stream", bytes.NewReader([]byte("not an SW handshake")))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("<html>")) {
		t.Fatalf("bad POST did not return decoy 400: %s %q", response.Status, body)
	}
}

func TestBadUUIDRejected(t *testing.T) {
	environment := newEnvironment(t)
	cfg := environment.clientConfig(config.CarrierH2Tunnel)
	cfg.UUID = "0e14877f-9df4-4a4f-851d-f2db6b2ff24f"
	client, _ := tlstcp.NewClient(cfg)
	client.TLSConfig = &utls.Config{InsecureSkipVerify: true}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if tunnel, err := client.Connect(ctx); err == nil {
		tunnel.Close()
		t.Fatal("invalid UUID established a tunnel")
	}
}

func TestSOCKS5Relay(t *testing.T) {
	environment := newEnvironment(t)
	tunnel := environment.connect(t, config.CarrierRawStream)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = (&socks5.Server{Tunnel: tunnel}).Serve(ctx, listener) }()
	defer listener.Close()
	dialer, err := proxy.SOCKS5("tcp", listener.Addr().String(), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := dialer.Dial("tcp", environment.echo)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	message := []byte("through-socks5")
	if _, err := connection.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(connection, response); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, message) {
		t.Fatalf("SOCKS5 echo = %q", response)
	}
}

func listenEcho(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func writeCertificate(t *testing.T, directory string) (string, string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestTunnelPaths(t *testing.T) {
	for _, path := range tlstcp.TunnelPaths {
		if !tlstcp.IsTunnelPath(path) {
			t.Fatal(fmt.Sprintf("tunnel path %q not recognized", path))
		}
	}
}
