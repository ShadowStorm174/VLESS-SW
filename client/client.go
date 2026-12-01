// Package client coordinates all SW carriers and their ordered fallback chain.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"

	quicgo "github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"

	quiccarrier "vless-sw/carrier/quic"
	"vless-sw/carrier/tlstcp"
	"vless-sw/config"
	"vless-sw/session"
)

// Client reuses per-carrier handshake state while trying heterogeneous fallbacks.
type Client struct {
	Config     config.Client
	TLSConfig  *tls.Config
	UTLSConfig *utls.Config
	QUICConfig *quicgo.Config
	Dialer     *net.Dialer
	MaxStreams int

	connectMu sync.Mutex
	tcp       *tlstcp.Client
	quic      *quiccarrier.Client
}

func New(cfg config.Client) (*Client, error) {
	cfg.SetDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{Config: cfg, MaxStreams: 256}, nil
}

func (c *Client) Connect(ctx context.Context) (session.Tunnel, error) {
	c.connectMu.Lock()
	defer c.connectMu.Unlock()
	attempts := []config.Client{c.Config}
	for _, fallback := range c.Config.Fallbacks {
		attempt := c.Config
		attempt.SNI = fallback.SNI
		attempt.Carrier = fallback.Carrier
		attempt.Fallbacks = nil
		attempts = append(attempts, attempt)
	}
	errs := make([]error, 0, len(attempts))
	for _, attempt := range attempts {
		attempt.Fallbacks = nil
		tunnel, err := c.connectAttempt(ctx, attempt)
		if err == nil {
			return tunnel, nil
		}
		errs = append(errs, fmt.Errorf("%s/%s: %w", attempt.SNI, attempt.Carrier, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func (c *Client) connectAttempt(ctx context.Context, cfg config.Client) (session.Tunnel, error) {
	switch cfg.Carrier {
	case config.CarrierH2Tunnel, config.CarrierRawStream:
		if c.tcp == nil {
			client, err := tlstcp.NewClient(cfg)
			if err != nil {
				return nil, err
			}
			c.tcp = client
		}
		client := c.tcp
		client.Config = cfg
		client.TLSConfig = c.UTLSConfig
		client.Dialer = c.Dialer
		client.MaxStreams = c.MaxStreams
		return client.Connect(ctx)
	case config.CarrierQUICStream, config.CarrierQUICDatagram:
		if c.quic == nil {
			client, err := quiccarrier.NewClient(cfg)
			if err != nil {
				return nil, err
			}
			c.quic = client
		}
		client := c.quic
		client.Config = cfg
		client.TLSConfig = c.TLSConfig
		client.QUICConfig = c.QUICConfig
		client.MaxStreams = c.MaxStreams
		return client.Connect(ctx)
	default:
		return nil, fmt.Errorf("unsupported carrier %q", cfg.Carrier)
	}
}
