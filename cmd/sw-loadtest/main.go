// sw-loadtest runs a sustained UDP echo through an SW client tunnel.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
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
	"vless-sw/sw/mux"
)

func main() {
	configPath := flag.String("config", "client.yaml", "SW client YAML")
	rootCA := flag.String("root-ca", "", "PEM root CA for the test server")
	duration := flag.Duration("duration", 20*time.Minute, "continuous UDP test duration")
	host := flag.String("udp-host", "127.0.0.1", "UDP echo target host as seen by the SW server")
	port := flag.Uint("udp-port", 38445, "UDP echo target port")
	payloadSize := flag.Int("payload-size", 512, "UDP payload bytes (8..1200)")
	parallel := flag.Int("parallel", 1, "number of concurrent UDP echo streams (1..128)")
	flag.Parse()
	if *duration <= 0 || *port == 0 || *port > 65535 || *payloadSize < 8 || *payloadSize > 1200 || *parallel < 1 || *parallel > 128 {
		fatal("invalid duration, UDP port, payload size, or parallel stream count")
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
	streams := make([]*mux.Stream, 0, *parallel)
	for i := 0; i < *parallel; i++ {
		stream, err := tunnel.Open(frame.Address{Command: frame.CommandUDP, Host: *host, Port: uint16(*port)})
		if err != nil {
			_ = tunnel.Close()
			fatal("open UDP stream: ", err)
		}
		streams = append(streams, stream)
	}
	defer tunnel.Close()

	var count, bytesSent, totalRTT atomic.Uint64
	var maxRTT atomic.Uint64
	var lastProgress atomic.Int64
	start := time.Now()
	lastProgress.Store(start.UnixNano())
	done := make(chan error, len(streams))
	for workerID, stream := range streams {
		go func(workerID int, stream *mux.Stream) {
			var sequence uint64
			for {
				select {
				case <-ctx.Done():
					done <- nil
					return
				default:
				}
				payload := make([]byte, *payloadSize)
				binary.BigEndian.PutUint64(payload[:8], sequence)
				for i := 8; i < len(payload); i++ {
					payload[i] = byte(sequence + uint64(i))
				}
				sentAt := time.Now()
				if err := stream.WriteDatagram(*host, uint16(*port), payload); err != nil {
					if ctx.Err() != nil {
						done <- nil
					} else {
						done <- fmt.Errorf("send datagram %d: %w", sequence, err)
					}
					return
				}
				_, echoed, err := stream.ReadDatagram()
				if err != nil {
					if ctx.Err() != nil && (errors.Is(err, io.EOF) || errors.Is(err, mux.ErrClosed) || errors.Is(err, mux.ErrStreamClosed)) {
						done <- nil
					} else {
						done <- fmt.Errorf("receive datagram %d: %w", sequence, err)
					}
					return
				}
				if len(echoed) != len(payload) || binary.BigEndian.Uint64(echoed[:8]) != sequence {
					done <- fmt.Errorf("echo mismatch at datagram %d", sequence)
					return
				}
				rtt := uint64(time.Since(sentAt))
				count.Add(1)
				bytesSent.Add(uint64(len(payload)))
				lastProgress.Store(time.Now().UnixNano())
				totalRTT.Add(rtt)
				for old := maxRTT.Load(); rtt > old && !maxRTT.CompareAndSwap(old, rtt); old = maxRTT.Load() {
				}
				sequence++
			}
		}(workerID, stream)
	}

	timer := time.NewTimer(*duration)
	ticker := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	defer ticker.Stop()
	fmt.Printf("Sustained UDP/ratchet test started: server=%s carrier=%s target=%s:%d duration=%s payload=%d bytes parallel=%d\n", cfg.Server, cfg.Carrier, *host, *port, *duration, *payloadSize, *parallel)
	if cfg.Carrier == config.CarrierQUICDatagram {
		fmt.Println("QUIC DATAGRAM records carry an authenticated epoch and replay-window sequence; this run exercises their time/count ratchet.")
	} else {
		fmt.Println("UDP frames use the reliable encrypted record layer; this run exercises its time ratchet while keeping UDP traffic active.")
	}
	completed := 0
	for completed < len(streams) {
		select {
		case err := <-done:
			completed++
			if err != nil {
				_ = tunnel.Close()
				stop()
				for completed < len(streams) {
					<-done
					completed++
				}
				fatal("load test: ", err)
			}
			printStats(start, count.Load(), bytesSent.Load(), totalRTT.Load(), maxRTT.Load())
			return
		case <-ticker.C:
			if quiet := time.Since(time.Unix(0, lastProgress.Load())); quiet > 15*time.Second {
				_ = tunnel.Close()
				stop()
				for completed < len(streams) {
					<-done
					completed++
				}
				fatal(fmt.Sprintf("UDP echo stalled: no successful datagram for %s", quiet.Round(time.Second)))
			}
			if time.Since(start)%(30*time.Second) < 5*time.Second {
				printStats(start, count.Load(), bytesSent.Load(), totalRTT.Load(), maxRTT.Load())
			}
		case <-timer.C:
			stop()
			_ = tunnel.Close()
			for completed < len(streams) {
				if err := <-done; err != nil {
					fatal("load test: ", err)
				}
				completed++
			}
			printStats(start, count.Load(), bytesSent.Load(), totalRTT.Load(), maxRTT.Load())
			fmt.Printf("duration gate reached; elapsed beyond 15m: %s\n", reached(start, 15*time.Minute))
			return
		case <-ctx.Done():
			_ = tunnel.Close()
			for completed < len(streams) {
				if err := <-done; err != nil {
					fatal("load test: ", err)
				}
				completed++
			}
			printStats(start, count.Load(), bytesSent.Load(), totalRTT.Load(), maxRTT.Load())
			return
		}
	}
}

func printStats(start time.Time, count, bytesSent, totalRTT, maxRTT uint64) {
	elapsed := time.Since(start)
	avg := time.Duration(0)
	if count > 0 {
		avg = time.Duration(totalRTT / count)
	}
	fmt.Printf("elapsed=%s datagrams=%d payload_bytes=%d rate=%.1f datagrams/s rtt_avg=%s rtt_max=%s\n", elapsed.Round(time.Second), count, bytesSent, float64(count)/elapsed.Seconds(), avg, time.Duration(maxRTT))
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
