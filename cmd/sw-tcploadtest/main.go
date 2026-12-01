// sw-tcploadtest exercises sustained TCP byte-stream forwarding and record ratcheting.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"

	"vless-sw/client"
	"vless-sw/config"
	"vless-sw/sw/frame"
)

func main() {
	configPath := flag.String("config", "client.yaml", "SW client YAML")
	rootCA := flag.String("root-ca", "", "PEM root CA for the test server")
	duration := flag.Duration("duration", 20*time.Minute, "continuous TCP echo duration")
	host := flag.String("tcp-host", "127.0.0.1", "TCP echo target host as seen by the SW server")
	port := flag.Uint("tcp-port", 38446, "TCP echo target port")
	payloadSize := flag.Int("payload-size", 512, "echo payload bytes (8..16384)")
	flag.Parse()
	if *duration <= 0 || *port == 0 || *port > 65535 || *payloadSize < 8 || *payloadSize > 16384 {
		fatal("invalid duration, TCP port, or payload size")
	}
	cfg, err := config.LoadClient(*configPath)
	if err != nil {
		fatal("load client config: ", err)
	}
	coordinator, err := client.New(cfg)
	if err != nil {
		fatal("create client: ", err)
	}
	if *rootCA != "" {
		pem, err := os.ReadFile(*rootCA)
		if err != nil {
			fatal("read root CA: ", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			fatal("root CA contains no PEM certificates")
		}
		coordinator.UTLSConfig = &utls.Config{RootCAs: roots}
		coordinator.TLSConfig = &tls.Config{RootCAs: roots}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tunnel, err := coordinator.Connect(ctx)
	if err != nil {
		fatal("connect SW tunnel: ", err)
	}
	stream, err := tunnel.Open(frame.Address{Command: frame.CommandTCP, Host: *host, Port: uint16(*port)})
	if err != nil {
		_ = tunnel.Close()
		fatal("open TCP stream: ", err)
	}
	defer tunnel.Close()

	var count, byteCount, totalRTT atomic.Uint64
	var maxRTT atomic.Uint64
	var lastProgress atomic.Int64
	start := time.Now()
	lastProgress.Store(start.UnixNano())
	done := make(chan error, 1)
	go func() {
		payload := make([]byte, *payloadSize)
		echo := make([]byte, *payloadSize)
		var sequence uint64
		for {
			select {
			case <-ctx.Done():
				done <- nil
				return
			default:
			}
			for i := range payload {
				payload[i] = byte(sequence + uint64(i))
			}
			binary.BigEndian.PutUint64(payload[:8], sequence)
			sentAt := time.Now()
			if _, err := stream.Write(payload); err != nil {
				if ctx.Err() != nil {
					done <- nil
				} else {
					done <- err
				}
				return
			}
			if _, err := io.ReadFull(stream, echo); err != nil {
				if ctx.Err() != nil {
					done <- nil
				} else {
					done <- err
				}
				return
			}
			if binary.BigEndian.Uint64(echo[:8]) != sequence {
				done <- fmt.Errorf("echo sequence mismatch: got %d want %d", binary.BigEndian.Uint64(echo[:8]), sequence)
				return
			}
			rtt := uint64(time.Since(sentAt))
			count.Add(1)
			byteCount.Add(uint64(len(payload)))
			lastProgress.Store(time.Now().UnixNano())
			totalRTT.Add(rtt)
			for old := maxRTT.Load(); rtt > old && !maxRTT.CompareAndSwap(old, rtt); old = maxRTT.Load() {
			}
			sequence++
		}
	}()

	timer := time.NewTimer(*duration)
	ticker := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	defer ticker.Stop()
	fmt.Printf("Sustained TCP/ratchet test started: server=%s carrier=%s target=%s:%d duration=%s payload=%d bytes\n", cfg.Server, cfg.Carrier, *host, *port, *duration, *payloadSize)
	for {
		select {
		case err := <-done:
			if err != nil {
				fatal("TCP load test: ", err)
			}
			printStats(start, count.Load(), byteCount.Load(), totalRTT.Load(), maxRTT.Load())
			return
		case <-ticker.C:
			if quiet := time.Since(time.Unix(0, lastProgress.Load())); quiet > 15*time.Second {
				_ = tunnel.Close()
				stop()
				<-done
				fatal("TCP echo stalled: no successful exchange for ", quiet.Round(time.Second))
			}
			if time.Since(start)%(30*time.Second) < 5*time.Second {
				printStats(start, count.Load(), byteCount.Load(), totalRTT.Load(), maxRTT.Load())
			}
		case <-timer.C:
			stop()
			_ = tunnel.Close()
			if err := <-done; err != nil {
				fatal("TCP load test: ", err)
			}
			printStats(start, count.Load(), byteCount.Load(), totalRTT.Load(), maxRTT.Load())
			fmt.Printf("duration gate reached; elapsed beyond 15m: %s\n", reached(start, 15*time.Minute))
			return
		case <-ctx.Done():
			_ = tunnel.Close()
			err := <-done
			if err != nil {
				fatal("TCP load test: ", err)
			}
			printStats(start, count.Load(), byteCount.Load(), totalRTT.Load(), maxRTT.Load())
			return
		}
	}
}

func printStats(start time.Time, count, byteCount, totalRTT, maxRTT uint64) {
	elapsed := time.Since(start)
	avg := time.Duration(0)
	if count > 0 {
		avg = time.Duration(totalRTT / count)
	}
	fmt.Printf("elapsed=%s exchanges=%d payload_bytes=%d rate=%.1f exchanges/s rtt_avg=%s rtt_max=%s\n", elapsed.Round(time.Second), count, byteCount, float64(count)/elapsed.Seconds(), avg, time.Duration(maxRTT))
}

func reached(start time.Time, gate time.Duration) string {
	if time.Since(start) >= gate {
		return "reached"
	}
	return "not reached"
}

func fatal(prefix string, values ...any) {
	fmt.Fprint(os.Stderr, prefix)
	fmt.Fprintln(os.Stderr, values...)
	os.Exit(1)
}
