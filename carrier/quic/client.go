// Package quic implements QUIC v1 stream and DATAGRAM SW carriers.
package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"vless-sw/config"
	"vless-sw/shaping"
	swcrypto "vless-sw/sw/crypto"
	"vless-sw/sw/frame"
	"vless-sw/sw/handshake"
	"vless-sw/sw/mux"
)

const (
	ModeStream   byte = 0
	ModeDatagram byte = 1
)

// Tunnel is a multiplexed SW session over one QUIC connection.
type Tunnel struct {
	mux        *mux.Mux
	connection *quicgo.Conn
	serveErr   chan error
}

func (t *Tunnel) Open(address frame.Address) (*mux.Stream, error) {
	return t.mux.Open(address)
}

func (t *Tunnel) OpenRaw(request frame.RawRequest) (*mux.Stream, error) {
	return t.mux.OpenRaw(request)
}

func (t *Tunnel) Close() error {
	_ = t.mux.Close()
	return t.connection.CloseWithError(0, "")
}

func (t *Tunnel) Done() <-chan struct{} { return t.mux.Done() }
func (t *Tunnel) Err() error            { return t.mux.Err() }

type Client struct {
	Config     config.Client
	Handshake  *handshake.Client
	TLSConfig  *tls.Config
	QUICConfig *quicgo.Config
	MaxStreams int
}

func NewClient(cfg config.Client) (*Client, error) {
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Carrier != config.CarrierQUICStream && cfg.Carrier != config.CarrierQUICDatagram {
		return nil, fmt.Errorf("carrier %s is not supported by QUIC client", cfg.Carrier)
	}
	handshakeClient, err := handshake.NewClient(cfg.UUID)
	if err != nil {
		return nil, err
	}
	return &Client{Config: cfg, Handshake: handshakeClient, MaxStreams: 256}, nil
}

func (c *Client) Connect(ctx context.Context) (*Tunnel, error) {
	tlsConfig := c.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.ServerName = c.Config.SNI
	tlsConfig.NextProtos = []string{"h3"}
	tlsConfig.MinVersion = tls.VersionTLS13
	quicConfig := c.QUICConfig
	if quicConfig == nil {
		quicConfig = ChromeConfig()
	}
	quicConfig = quicConfig.Clone()
	quicConfig.Versions = []quicgo.Version{quicgo.Version1}
	quicConfig.EnableDatagrams = true
	if quicConfig.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 60 * time.Second
	}
	connection, err := quicgo.DialAddr(ctx, c.Config.Server, tlsConfig, quicConfig)
	if err != nil {
		return nil, fmt.Errorf("QUIC dial: %w", err)
	}
	fail := func(err error) (*Tunnel, error) {
		_ = connection.CloseWithError(0, "")
		return nil, err
	}
	control, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return fail(fmt.Errorf("open QUIC control stream: %w", err))
	}
	session, err := c.Handshake.Handshake(control)
	if err != nil {
		return fail(err)
	}
	mode := ModeStream
	if c.Config.Carrier == config.CarrierQUICDatagram {
		mode = ModeDatagram
	}
	if _, err := control.Write([]byte{mode}); err != nil {
		return fail(fmt.Errorf("select QUIC carrier mode: %w", err))
	}
	var frames mux.FrameConn
	if mode == ModeDatagram {
		state := connection.ConnectionState()
		if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
			return fail(errors.New("QUIC peer did not negotiate DATAGRAM support"))
		}
		sendKey, receiveKey := swcrypto.DeriveDatagramKeys(session.Keys, true)
		send, err := swcrypto.NewDirectionCipher(sendKey)
		if err != nil {
			return fail(err)
		}
		receive, err := swcrypto.NewDirectionCipher(receiveKey)
		if err != nil {
			return fail(err)
		}
		frames, err = frame.NewPacketConn(connection.Context(), connection, send, receive)
		if err != nil {
			return fail(err)
		}
	} else {
		frames, err = frame.NewConn(control, session.Send, session.Receive)
		if err != nil {
			return fail(err)
		}
	}
	shaped, err := shaping.Wrap(frames, c.Config.Shaping)
	if err != nil {
		return fail(err)
	}
	streams, err := mux.New(shaped, true, c.MaxStreams)
	if err != nil {
		return fail(err)
	}
	tunnel := &Tunnel{mux: streams, connection: connection, serveErr: make(chan error, 1)}
	go func() { tunnel.serveErr <- streams.Serve() }()
	return tunnel, nil
}
