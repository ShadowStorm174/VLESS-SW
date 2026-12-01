// sw-timing-audit compares invalid SW authentication with a malformed decoy
// request that follows the same HTTP/2 path and receives the same 400 page.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	swclient "vless-sw/client"
	"vless-sw/config"
)

func main() {
	configPath := flag.String("config", "client.yaml", "client YAML")
	rootCA := flag.String("root-ca", "", "test CA PEM")
	samples := flag.Int("samples", 100, "paired samples per class (minimum 10)")
	output := flag.String("output", "timing-audit.csv", "raw sample CSV output")
	timeout := flag.Duration("timeout", 8*time.Second, "timeout per request")
	flag.Parse()
	if *samples < 10 || *timeout <= 0 {
		fatal("samples must be >=10 and timeout must be positive")
	}
	cfg, err := config.LoadClient(*configPath)
	if err != nil {
		fatal("load config: ", err)
	}
	roots := x509.NewCertPool()
	if *rootCA != "" {
		pem, err := os.ReadFile(*rootCA)
		if err != nil {
			fatal("read CA: ", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			fatal("root CA contains no certificates")
		}
	}

	bad := make([]float64, 0, *samples)
	decoy := make([]float64, 0, *samples)
	file, err := os.Create(*output)
	if err != nil {
		fatal("create CSV: ", err)
	}
	csvw := csv.NewWriter(file)
	if err := csvw.Write([]string{"sample", "bad_auth_400_ns", "decoy_400_ns"}); err != nil {
		fatal("write CSV header: ", err)
	}
	for i := 0; i < *samples; i++ {
		var badTime, decoyTime time.Duration
		if i%2 == 0 {
			badTime = measureBadAuth(cfg, roots, *timeout)
			decoyTime = measureDecoy400(cfg, roots, *timeout)
		} else {
			decoyTime = measureDecoy400(cfg, roots, *timeout)
			badTime = measureBadAuth(cfg, roots, *timeout)
		}
		bad = append(bad, float64(badTime))
		decoy = append(decoy, float64(decoyTime))
		if err := csvw.Write([]string{fmt.Sprint(i + 1), fmt.Sprint(badTime.Nanoseconds()), fmt.Sprint(decoyTime.Nanoseconds())}); err != nil {
			fatal("write CSV row: ", err)
		}
	}
	csvw.Flush()
	if err := csvw.Error(); err != nil {
		fatal("flush CSV: ", err)
	}
	if err := file.Close(); err != nil {
		fatal("close CSV: ", err)
	}
	d, p := ksTwoSample(bad, decoy)
	fmt.Printf("samples_per_class=%d\n", *samples)
	fmt.Printf("bad_auth_400 median=%s p95=%s\n", durationQuantile(bad, .5), durationQuantile(bad, .95))
	fmt.Printf("decoy_400 median=%s p95=%s\n", durationQuantile(decoy, .5), durationQuantile(decoy, .95))
	fmt.Printf("ks_D=%.6f ks_p=%.6f alpha=0.05\n", d, p)
	if p <= .05 {
		fmt.Println("RESULT: timing distributions differ at alpha=0.05; inspect raw samples and calibrate response budget.")
	} else {
		fmt.Println("RESULT: this sample did not detect a difference at alpha=0.05; this is not proof of equivalence.")
	}
	fmt.Printf("raw_samples=%s\n", *output)
}

func measureBadAuth(cfg config.Client, roots *x509.CertPool, timeout time.Duration) time.Duration {
	badCfg := cfg
	badCfg.UUID = randomUUID()
	c, err := swclient.New(badCfg)
	if err != nil {
		fatal("create invalid-auth client: ", err)
	}
	c.UTLSConfig = &utls.Config{RootCAs: roots}
	c.TLSConfig = &tls.Config{RootCAs: roots}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	_, err = c.Connect(ctx)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "400 Bad Request") {
		fatal("bad-auth request did not receive the decoy HTTP 400 response: ", err)
	}
	return elapsed
}

func measureDecoy400(cfg config.Client, roots *x509.CertPool, timeout time.Duration) time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		fatal("decoy TCP dial: ", err)
	}
	profile, err := helloID(cfg.Profile)
	if err != nil {
		_ = raw.Close()
		fatal("uTLS profile: ", err)
	}
	tlsCfg := &utls.Config{RootCAs: roots, ServerName: cfg.SNI, NextProtos: []string{"h2"}, MinVersion: utls.VersionTLS13}
	uconn := utls.UClient(raw, tlsCfg, profile)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		fatal("decoy uTLS handshake: ", err)
	}
	h2Client, err := (&http2.Transport{}).NewClientConn(uconn)
	if err != nil {
		_ = uconn.Close()
		fatal("decoy HTTP/2 setup: ", err)
	}
	u := url.URL{Scheme: "https", Host: cfg.Server, Path: "/api/v2/sync"}
	request, err := http.NewRequest(http.MethodPost, u.String(), bytes.NewReader(nil))
	if err != nil {
		_ = h2Client.Close()
		fatal("create decoy request: ", err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("Origin", "https://"+cfg.SNI)
	request.Header.Set("Referer", "https://"+cfg.SNI+"/")
	response, err := h2Client.RoundTrip(request)
	elapsed := time.Since(start)
	if err != nil {
		_ = h2Client.Close()
		fatal("decoy 400 request: ", err)
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 16*1024))
	_ = response.Body.Close()
	_ = h2Client.Close()
	if readErr != nil || response.StatusCode != http.StatusBadRequest {
		fatal("malformed decoy request expected HTTP 400, got ", response.Status, " body_error=", readErr)
	}
	return elapsed
}

func helloID(profile string) (utls.ClientHelloID, error) {
	switch profile {
	case "", "chrome", "chrome_auto", "chrome_131":
		return utls.HelloChrome_131, nil
	case "chrome_133", "chrome_latest":
		return utls.HelloChrome_133, nil
	case "firefox", "firefox_auto":
		return utls.HelloFirefox_Auto, nil
	case "safari", "safari_auto":
		return utls.HelloSafari_Auto, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unsupported uTLS profile %q", profile)
	}
}

func randomUUID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		fatal("generate UUID: ", err)
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func ksTwoSample(a, b []float64) (float64, float64) {
	x, y := append([]float64(nil), a...), append([]float64(nil), b...)
	sort.Float64s(x)
	sort.Float64s(y)
	i, j := 0, 0
	d := 0.0
	for i < len(x) || j < len(y) {
		var v float64
		if j == len(y) || (i < len(x) && x[i] <= y[j]) {
			v = x[i]
		} else {
			v = y[j]
		}
		for i < len(x) && x[i] <= v {
			i++
		}
		for j < len(y) && y[j] <= v {
			j++
		}
		d = math.Max(d, math.Abs(float64(i)/float64(len(x))-float64(j)/float64(len(y))))
	}
	ne := math.Sqrt(float64(len(x)*len(y)) / float64(len(x)+len(y)))
	lambda := (ne + .12 + .11/ne) * d
	p := 0.0
	for k := 1; k < 100; k++ {
		term := math.Exp(-2 * float64(k*k) * lambda * lambda)
		if k%2 == 1 {
			p += 2 * term
		} else {
			p -= 2 * term
		}
	}
	return d, math.Max(0, math.Min(1, p))
}

func durationQuantile(values []float64, q float64) time.Duration {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	index := int(math.Ceil(q*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return time.Duration(sorted[index])
}

func fatal(prefix string, values ...any) {
	fmt.Fprint(os.Stderr, prefix)
	fmt.Fprintln(os.Stderr, values...)
	os.Exit(1)
}
