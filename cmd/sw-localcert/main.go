// sw-localcert creates a private ECDSA certificate for the loopback VLESS TLS adapter.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	out := flag.String("out", "", "private output directory for local-cert.pem and local-key.pem")
	flag.Parse()
	if *out == "" {
		fail("-out is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail("generate ECDSA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		fail("generate serial: %v", err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		fail("create certificate: %v", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		fail("marshal private key: %v", err)
	}
	if err := os.MkdirAll(*out, 0700); err != nil {
		fail("create output directory: %v", err)
	}
	certPath := filepath.Join(*out, "local-cert.pem")
	keyPath := filepath.Join(*out, "local-key.pem")
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Stat(path); err == nil {
			fail("refusing to overwrite %s", path)
		} else if !os.IsNotExist(err) {
			fail("inspect %s: %v", path, err)
		}
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		fail("write private key: %v", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		_ = os.Remove(keyPath)
		fail("write certificate: %v", err)
	}
	hash := sha256.Sum256(der)
	fmt.Printf("pinnedPeerCertSha256=%s\n", hex.EncodeToString(hash[:]))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
