package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	utls "github.com/refraction-networking/utls"

	"vless-sw/client"
	"vless-sw/config"
	"vless-sw/session"
	"vless-sw/socks5"
	"vless-sw/sw/frame"
	"vless-sw/vlesscompat"
)

func main() {
	path := flag.String("config", "client.yaml", "path to client YAML configuration")
	listen := flag.String("listen", "127.0.0.1:1080", "local SOCKS5 listen address")
	vlessListen := flag.String("vless-listen", "", "optional local VLESS_RAW TCP adapter address, e.g. 127.0.0.1:1081")
	vlessTLSCert := flag.String("vless-tls-cert", "", "PEM certificate for the local VLESS adapter TLS listener")
	vlessTLSKey := flag.String("vless-tls-key", "", "PEM private key for the local VLESS adapter TLS listener")
	bindInterface := flag.String("bind-interface", "", "outbound TCP network interface (Linux/Android), e.g. wlan0")
	rootCA := flag.String("root-ca", "", "PEM CA certificate for a private test or deployment CA")
	check := flag.Bool("check", false, "validate configuration and exit")
	flag.Parse()
	cfg, err := config.LoadClient(*path)
	if err != nil {
		fatal("configuration error: ", err)
	}
	fmt.Printf("configuration valid: mode=%s server=%s sni=%s carrier=%s\n", cfg.Mode, cfg.Server, cfg.SNI, cfg.Carrier)
	if *check {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	coordinator, err := client.New(cfg)
	if err != nil {
		fatal("client setup: ", err)
	}
	if *bindInterface != "" {
		coordinator.Dialer, err = interfaceDialer(*bindInterface)
		if err != nil {
			fatal("bind interface: ", err)
		}
	}
	if *rootCA != "" {
		pem, err := os.ReadFile(*rootCA)
		if err != nil {
			fatal("root CA: ", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			fatal("root CA: ", errors.New("no PEM certificates found"))
		}
		coordinator.UTLSConfig = &utls.Config{RootCAs: roots}
		coordinator.TLSConfig = &tls.Config{RootCAs: roots}
	}
	connect := session.Connector(coordinator.Connect)
	tunnel, err := connect(ctx)
	if err != nil {
		fatal("connect tunnel: ", err)
	}
	var managed session.Tunnel = tunnel
	if cfg.Shaping.SessionRotate != "" && cfg.Shaping.SessionRotate != "off" {
		minimum, maximum, err := config.ParseDurationRange(cfg.Shaping.SessionRotate)
		if err != nil {
			_ = tunnel.Close()
			fatal("session rotation: ", err)
		}
		rotator, err := session.NewRotator(ctx, tunnel, connect, minimum, maximum)
		if err != nil {
			_ = tunnel.Close()
			fatal("session rotation: ", err)
		}
		managed = rotator
		fmt.Printf("session rotation enabled: %s\n", cfg.Shaping.SessionRotate)
	}
	defer managed.Close()
	if active, ok := managed.(interface{ Done() <-chan struct{} }); ok {
		go func() {
			select {
			case <-active.Done():
				stop()
			case <-ctx.Done():
			}
		}()
	}
	if *vlessListen != "" {
		rawTunnel, ok := managed.(vlesscompat.RawTunnel)
		if !ok {
			fatal("VLESS adapter: ", errors.New("connected tunnel does not support VLESS_RAW"))
		}
		listener, err := net.Listen("tcp", *vlessListen)
		if err != nil {
			fatal("VLESS adapter listen: ", err)
		}
		defer listener.Close()
		if (*vlessTLSCert == "") != (*vlessTLSKey == "") {
			fatal("VLESS adapter TLS: ", errors.New("certificate and key must be provided together"))
		}
		if *vlessTLSCert != "" {
			pair, err := tls.LoadX509KeyPair(*vlessTLSCert, *vlessTLSKey)
			if err != nil {
				fatal("VLESS adapter TLS: ", err)
			}
			listener = tls.NewListener(listener, &tls.Config{
				Certificates: []tls.Certificate{pair},
				MinVersion:   tls.VersionTLS13,
			})
		}
		fmt.Printf("VLESS_RAW adapter listening on %s (TLS=%t)\n", *vlessListen, *vlessTLSCert != "")
		bridge := &vlesscompat.Bridge{Tunnel: rawTunnel}
		if cfg.LocalVLESSUUID != "" {
			local, err := frame.UUIDFromString(cfg.LocalVLESSUUID)
			if err != nil {
				fatal("invalid local VLESS identity: ", err)
			}
			remote, err := frame.UUIDFromString(cfg.UUID)
			if err != nil {
				fatal("invalid SW identity: ", err)
			}
			bridge.Identity = &vlesscompat.Identity{Local: local, Remote: remote}
		}
		if err := bridge.Serve(ctx, listener); err != nil {
			fatal("VLESS adapter: ", err)
		}
		return
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		fatal("SOCKS5 listen: ", err)
	}
	defer listener.Close()
	fmt.Printf("SOCKS5 listening on %s\n", listener.Addr())
	if err := (&socks5.Server{Tunnel: managed}).Serve(ctx, listener); err != nil {
		fatal("SOCKS5 server: ", err)
	}
}

func fatal(prefix string, err error) {
	fmt.Fprintln(os.Stderr, prefix, err)
	os.Exit(1)
}

