// sw-test-target serves a local HTTP response and a UDP echo endpoint for
// controlled SW transport/load tests.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	httpAddr := flag.String("http", "127.0.0.1:38444", "HTTP echo listen address")
	tcpAddr := flag.String("tcp", "127.0.0.1:38446", "TCP byte-stream echo listen address")
	udpAddr := flag.String("udp", "127.0.0.1:38445", "UDP echo listen address")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := &http.Server{Addr: *httpAddr, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprint(w, "remote-e2e-ok")
	})}
	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		log.Fatal("listen UDP echo: ", err)
	}
	defer pc.Close()
	tcpListener, err := net.Listen("tcp", *tcpAddr)
	if err != nil {
		log.Fatal("listen TCP echo: ", err)
	}
	defer tcpListener.Close()
	go func() {
		<-ctx.Done()
		_ = server.Shutdown(context.Background())
		_ = pc.Close()
		_ = tcpListener.Close()
	}()
	go func() {
		for {
			conn, err := tcpListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := io.Copy(conn, conn); err != nil {
					log.Printf("TCP echo: %v", err)
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(buf[:n], addr); err != nil {
				log.Printf("UDP echo write: %v", err)
			}
		}
	}()
	log.Printf("test target listening: http=%s tcp=%s udp=%s", *httpAddr, *tcpAddr, *udpAddr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("HTTP echo server: ", err)
	}
}
