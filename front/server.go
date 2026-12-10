// Package front terminates TLS and routes web, raw-stream and h2-tunnel traffic.
package front

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/http2"

	"vless-sw/carrier/tlstcp"
	swclient "vless-sw/client"
	"vless-sw/config"
	"vless-sw/decoy"
	"vless-sw/dispatch"
	"vless-sw/shaping"
	swcrypto "vless-sw/sw/crypto"
	"vless-sw/sw/frame"
	"vless-sw/sw/handshake"
	"vless-sw/sw/mux"
)

// Server is a combined decoy HTTPS and SW server.
type Server struct {
	Config           config.Server
	TLSConfig        *tls.Config
	Store            *handshake.MemoryStore
	Tickets          *handshake.TicketManager
	Replay           *handshake.ReplayCache
	HandshakeLimits  *handshake.IPHandshakeLimiter
	UserRates        map[[8]byte]int64
	StreamQuota      *mux.StreamQuota
	Site             *decoy.Site
	Dispatcher       *dispatch.Dispatcher
	HandshakeTimeout time.Duration
	MinHandshakeTime time.Duration
	HandshakeJitter  time.Duration
	Now              func() time.Time
}

func New(cfg config.Server) (*Server, error) {
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	site, err := decoy.New(cfg.DecoyRoot)
	if err != nil {
		return nil, err
	}
	store := handshake.NewMemoryStore()
	rates := make(map[[8]byte]int64, len(cfg.Users))
	for _, user := range cfg.Users {
		index, err := store.AddUUID(user.UUID)
		if err != nil {
			return nil, err
		}
		if user.Rate != "" {
			rate, err := config.ParseBitRate(user.Rate)
			if err != nil {
				return nil, fmt.Errorf("user %s rate: %w", user.UUID, err)
			}
			rates[index] = rate
		}
	}
	handshakeRate, err := config.ParseHandshakeRate(cfg.Limits.HandshakesPerIP)
	if err != nil {
		return nil, err
	}
	certificates := make([]tls.Certificate, 0, len(cfg.Certs))
	for _, item := range cfg.Certs {
		certificate, err := tls.LoadX509KeyPair(item.Cert, item.Key)
		if err != nil {
			return nil, fmt.Errorf("load certificate for %s: %w", item.SNI, err)
		}
		certificates = append(certificates, certificate)
	}
	tickets := handshake.NewTicketManager(store)
	tickets.SetEpoch(cfg.TicketEpoch)
	var outbound dispatch.Outbound
	if len(cfg.OutboundChain) > 0 {
		chain := make(dispatch.ChainOutbound, 0, len(cfg.OutboundChain))
		for i, hop := range cfg.OutboundChain {
			switch hop.Type {
			case "freedom":
				chain = append(chain, dispatch.FreedomOutbound{})
			case "blackhole":
				chain = append(chain, dispatch.BlackholeOutbound{})
			case "sw":
				clientCfg, err := config.LoadClient(hop.ClientConfig)
				if err != nil {
					return nil, fmt.Errorf("load outbound_chain[%d] client config: %w", i, err)
				}
				coordinator, err := swclient.New(clientCfg)
				if err != nil {
					return nil, fmt.Errorf("initialize outbound_chain[%d] SW client: %w", i, err)
				}
				chain = append(chain, dispatch.SWOutbound{Connect: coordinator.Connect})
			}
		}
		outbound = chain
	} else if cfg.Outbound == "blackhole" {
		outbound = dispatch.BlackholeOutbound{}
	} else {
		outbound = dispatch.FreedomOutbound{}
	}
	return &Server{
		Config:          cfg,
		Store:           store,
		Tickets:         tickets,
		Replay:          handshake.NewReplayCache(),
		HandshakeLimits: handshake.NewIPHandshakeLimiter(handshakeRate),
		UserRates:       rates,
		StreamQuota:     mux.NewStreamQuota(),
		Site:            site,
		Dispatcher:      &dispatch.Dispatcher{Outbound: outbound},
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
			Certificates: certificates,
		},
		HandshakeTimeout: 15 * time.Second,
		MinHandshakeTime: 20 * time.Millisecond,
		HandshakeJitter:  20 * time.Millisecond,
		Now:              time.Now,
	}, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.Config.Listen)
	if err != nil {
		return err
	}
	return s.Serve(ctx, listener)
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serveConnection(connection)
	}
}

func (s *Server) serveConnection(connection net.Conn) {
	defer connection.Close()
	timeout := s.HandshakeTimeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	_ = connection.SetDeadline(time.Now().Add(timeout))
	tlsConnection := tls.Server(connection, s.TLSConfig)
	if err := tlsConnection.Handshake(); err != nil {
		return
	}
	buffered := &tlstcp.BufferedConn{Conn: tlsConnection, Reader: bufio.NewReader(tlsConnection)}
	first, err := buffered.Reader.Peek(1)
	if err != nil {
		return
	}
	if first[0] == handshake.Version {
		s.serveRaw(buffered)
		return
	}
	_ = connection.SetDeadline(time.Time{})
	server := &http2.Server{
		MaxUploadBufferPerStream:     6 * 1024 * 1024,
		MaxUploadBufferPerConnection: 15*1024*1024 + 65535,
	}
	server.ServeConn(buffered, &http2.ServeConnOpts{Handler: s})
}

func (s *Server) newHandshake() *handshake.Server {
	return &handshake.Server{Store: s.Store, Now: s.Now, Tickets: s.Tickets, Replay: s.Replay}
}

func (s *Server) allowHandshake(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	return s.HandshakeLimits.Allow(host)
}

func (s *Server) waitHandshake(start time.Time) {
	minimum := s.MinHandshakeTime
	if minimum <= 0 {
		return
	}
	budget := minimum
	if jitter := s.HandshakeJitter; jitter > 0 {
		var sample [8]byte
		if _, err := rand.Read(sample[:]); err == nil {
			budget += time.Duration(binary.BigEndian.Uint64(sample[:]) % uint64(jitter+1))
		}
	}
	if remaining := budget - time.Since(start); remaining > 0 {
		time.Sleep(remaining)
	}
}

func (s *Server) serveRaw(connection *tlstcp.BufferedConn) {
	if !s.allowHandshake(connection.RemoteAddr().String()) {
		return
	}
	start := time.Now()
	session, err := s.newHandshake().Handshake(connection)
	s.waitHandshake(start)
	if err != nil {
		return
	}
	_ = connection.SetDeadline(time.Time{})
	s.serveSession(connection, session)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && tlstcp.IsTunnelPath(r.URL.Path) {
		s.serveH2(w, r)
		return
	}
	s.Site.ServeHTTP(w, r)
}

func (s *Server) serveH2(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.Site.Error(w, http.StatusInternalServerError)
		return
	}
	if !s.allowHandshake(r.RemoteAddr) {
		panic(http.ErrAbortHandler)
	}
	start := time.Now()
	var response bytes.Buffer
	transport := readWriter{Reader: r.Body, Writer: &response}
	session, err := s.newHandshake().Handshake(transport)
	s.waitHandshake(start)
	if errors.Is(err, handshake.ErrReplay) {
		panic(http.ErrAbortHandler)
	}
	if err != nil {
		s.Site.Error(w, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(response.Bytes()); err != nil {
		return
	}
	flusher.Flush()
	stream := readWriter{Reader: r.Body, Writer: tlstcp.NewH2Writer(w, flusher.Flush, true)}
	s.serveSession(stream, session)
}

func (s *Server) shapeFrames(frames mux.FrameConn, index [8]byte) (mux.FrameConn, error) {
	var next mux.FrameConn = frames
	if rate := s.UserRates[index]; rate > 0 {
		limited, err := shaping.WrapRate(next, rate)
		if err != nil {
			return nil, err
		}
		next = limited
	}
	return shaping.Wrap(next, s.Config.Shaping)
}

func (s *Server) serveSession(transport io.ReadWriter, session *handshake.Session) {
	frames, err := frame.NewConn(transport, session.Send, session.Receive)
	if err != nil {
		return
	}
	s.serveFrames(frames, session)
}

func (s *Server) serveFrames(frames mux.FrameConn, session *handshake.Session) {
	shaped, err := s.shapeFrames(frames, session.Index)
	if err != nil {
		return
	}
	streams, err := mux.NewWithQuota(shaped, false, s.Config.Limits.MaxStreamsPerUser, session.Index, s.StreamQuota)
	if err != nil {
		return
	}
	streams.AcceptRaw(func(uuid [16]byte) bool {
		expected, ok := s.Store.Secret(session.Index)
		actual := swcrypto.SecretFromUUIDBytes(uuid)
		return ok && subtle.ConstantTimeCompare(expected[:], actual[:]) == 1
	})
	serveResult := make(chan error, 1)
	go func() { serveResult <- streams.Serve() }()
	_ = s.Dispatcher.Serve(streams)
	_ = streams.Close()
	<-serveResult
}

type readWriter struct {
	io.Reader
	io.Writer
}

type flushWriterAdapter struct {
	writer  io.Writer
	flusher http.Flusher
}

func (w *flushWriterAdapter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if n > 0 {
		w.flusher.Flush()
	}
	return n, err
}
