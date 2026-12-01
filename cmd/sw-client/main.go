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
	"vless-sw/vlesscompat"
)

func main() {
	path := flag.String("config", "client.yaml", "path to client YAML configuration")
	listen := flag.String("listen", "127.0.0.1:1080", "local SOCKS5 listen address")
	vlessListen := flag.String("vless-listen", "", "optional local VLESS_RAW TCP adapter address, e.g. 127.0.0.1:1081")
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
		fmt.Printf("VLESS_RAW adapter listening on %s\n", *vlessListen)
		if err := (&vlesscompat.Bridge{Tunnel: rawTunnel}).Serve(ctx, listener); err != nil {
			fatal("VLESS adapter: ", err)
		}
		return
	}
	fmt.Printf("SOCKS5 listening on %s\n", *listen)
	if err := (&socks5.Server{Tunnel: managed}).ListenAndServe(ctx, *listen); err != nil {
		fatal("SOCKS5 server: ", err)
	}
}

func fatal(prefix string, err error) {
	fmt.Fprintln(os.Stderr, prefix, err)
	os.Exit(1)
}
