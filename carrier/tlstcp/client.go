// Package tlstcp implements the SW TLS 1.3 TCP carrier with uTLS fingerprints.
package tlstcp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"vless-sw/config"
	"vless-sw/shaping"
	"vless-sw/sw/frame"
	"vless-sw/sw/handshake"
	"vless-sw/sw/mux"
)

var TunnelPaths = []string{"/api/v2/sync", "/upload/chunk", "/upload/session"}

// Tunnel is one established SW connection carrying many logical streams.
type Tunnel struct {
	mux      *mux.Mux
	close    io.Closer
	serveErr chan error
}

func (t *Tunnel) Open(address frame.Address) (*mux.Stream, error) {
	return t.mux.Open(address)
}

func (t *Tunnel) OpenRaw(request frame.RawRequest) (*mux.Stream, error) {
	return t.mux.OpenRaw(request)
}

func (t *Tunnel) Close() error {
	return t.mux.Close()
}

func (t *Tunnel) Done() <-chan struct{} { return t.mux.Done() }
func (t *Tunnel) Err() error            { return t.mux.Err() }

type Client struct {
	Config     config.Client
	Handshake  *handshake.Client
	TLSConfig  *utls.Config
	Dialer     *net.Dialer
	MaxStreams int
}

func NewClient(cfg config.Client) (*Client, error) {
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	handshakeClient, err := handshake.NewClient(cfg.UUID)
	if err != nil {
		return nil, err
	}
	return &Client{Config: cfg, Handshake: handshakeClient, MaxStreams: 256}, nil
}

func (c *Client) Connect(ctx context.Context) (*Tunnel, error) {
	attempts := []config.Client{c.Config}
	for _, fallback := range c.Config.Fallbacks {
		attempt := c.Config
		attempt.SNI = fallback.SNI
		attempt.Carrier = fallback.Carrier
		attempt.Fallbacks = nil
		attempts = append(attempts, attempt)
	}
	errorsByAttempt := make([]error, 0, len(attempts))
	for _, attempt := range attempts {
		clone := *c
		clone.Config = attempt
		tunnel, err := clone.connectOnce(ctx)
		if err == nil {
			return tunnel, nil
		}
		errorsByAttempt = append(errorsByAttempt, fmt.Errorf("%s/%s: %w", attempt.SNI, attempt.Carrier, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errorsByAttempt...)
}

func (c *Client) connectOnce(ctx context.Context) (*Tunnel, error) {
	uconn, err := c.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	transport := io.ReadWriter(uconn)
	var closer io.Closer = uconn
	if c.Config.Carrier == config.CarrierH2Tunnel {
		h2, err := c.startH2(ctx, uconn)
		if err != nil {
			_ = uconn.Close()
			return nil, err
		}
		transport = h2
		closer = h2
	} else if c.Config.Carrier != config.CarrierRawStream {
		_ = uconn.Close()
		return nil, fmt.Errorf("carrier %s is not implemented by tlstcp", c.Config.Carrier)
	}
	session, err := c.Handshake.Handshake(transport)
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	frames, err := frame.NewConn(transport, session.Send, session.Receive)
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	shaped, err := shaping.Wrap(frames, c.Config.Shaping)
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	streams, err := mux.New(shaped, true, c.MaxStreams)
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	tunnel := &Tunnel{mux: streams, close: closer, serveErr: make(chan error, 1)}
	go func() { tunnel.serveErr <- streams.Serve() }()
	return tunnel, nil
}

func (c *Client) dialTLS(ctx context.Context) (*utls.UConn, error) {
	dialer := c.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	raw, err := dialer.DialContext(ctx, "tcp", c.Config.Server)
	if err != nil {
		return nil, fmt.Errorf("dial TLS server: %w", err)
	}
	tlsConfig := c.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &utls.Config{}
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.ServerName = c.Config.SNI
	tlsConfig.NextProtos = []string{"h2"}
	profileName := c.Config.Profile
	if strings.EqualFold(profileName, "rotate") {
		profiles := []string{"chrome_131", "firefox_auto", "safari_auto", "chrome_133"}
		profileName = profiles[(profileRotation.Add(1)-1)%uint64(len(profiles))]
	}
	profile, err := clientHelloID(profileName)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	uconn := utls.UClient(raw, tlsConfig, profile)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	if state := uconn.ConnectionState(); state.NegotiatedProtocol != "h2" {
		_ = uconn.Close()
		return nil, fmt.Errorf("server negotiated ALPN %q instead of h2", state.NegotiatedProtocol)
	}
	return uconn, nil
}

var profileRotation atomic.Uint64

func clientHelloID(profile string) (utls.ClientHelloID, error) {
	switch strings.ToLower(profile) {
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

func IsTunnelPath(path string) bool {
	for _, candidate := range TunnelPaths {
		if path == candidate {
			return true
		}
	}
	return strings.HasPrefix(path, "/upload/") && len(path) > len("/upload/")
}

// BufferedConn preserves bytes peeked while classifying a TLS connection and
// forwards TLS state to the HTTP/2 server.
type BufferedConn struct {
	net.Conn
	Reader *bufio.Reader
}

func (c *BufferedConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }
func (c *BufferedConn) ConnectionState() tls.ConnectionState {
	if tlsConn, ok := c.Conn.(*tls.Conn); ok {
		return tlsConn.ConnectionState()
	}
	return tls.ConnectionState{}
}

type flushWriter struct {
	writer  io.Writer
	flusher http.Flusher
}

func (w *flushWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if n > 0 {
		w.flusher.Flush()
	}
	return n, err
}

type responseReader struct {
	once     sync.Once
	result   <-chan h2Result
	response *http.Response
	err      error
}

func (r *responseReader) Read(p []byte) (int, error) {
	r.once.Do(func() {
		result := <-r.result
		r.response, r.err = result.response, result.err
	})
	if r.err != nil {
		return 0, r.err
	}
	if r.response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, r.response.Body)
		return 0, fmt.Errorf("tunnel endpoint returned %s", r.response.Status)
	}
	return r.response.Body.Read(p)
}

type h2Result struct {
	response *http.Response
	err      error
}

type h2Transport struct {
	net.Conn
	requestBody *io.PipeWriter
	writer      *H2Writer
	reader      *responseReader
	cancel      context.CancelFunc
}

func (t *h2Transport) Read(p []byte) (int, error)  { return t.reader.Read(p) }
func (t *h2Transport) Write(p []byte) (int, error) { return t.writer.Write(p) }
func (t *h2Transport) Close() error {
	t.cancel()
	_ = t.requestBody.Close()
	return t.Conn.Close()
}

func (c *Client) startH2(ctx context.Context, uconn *utls.UConn) (*h2Transport, error) {
	http2Transport := &http2.Transport{}
	clientConn, err := http2Transport.NewClientConn(uconn)
	if err != nil {
		return nil, fmt.Errorf("start HTTP/2 client: %w", err)
	}
	requestBodyReader, requestBody := io.Pipe()
	requestContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	rotation := time.Now().UnixNano()
	path := TunnelPaths[rotation%int64(len(TunnelPaths))]
	target := &url.URL{Scheme: "https", Host: c.Config.SNI, Path: path}
	request, err := http.NewRequestWithContext(requestContext, http.MethodPost, target.String(), requestBodyReader)
	if err != nil {
		cancel()
		return nil, err
	}
	accept := []string{"application/octet-stream", "*/*"}[rotation%2]
	request.Header.Set("Accept", accept)
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("Origin", "https://"+c.Config.SNI)
	request.Header.Set("Referer", "https://"+c.Config.SNI+"/")
	results := make(chan h2Result, 1)
	go func() {
		response, err := clientConn.RoundTrip(request)
		results <- h2Result{response: response, err: err}
	}()
	return &h2Transport{
		Conn:        uconn,
		requestBody: requestBody,
		writer:      NewH2Writer(requestBody, nil, false),
		reader:      &responseReader{result: results},
		cancel:      cancel,
	}, nil
}
