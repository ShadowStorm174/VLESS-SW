// Package dispatch connects accepted SW streams to outbound network destinations.
package dispatch

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"vless-sw/session"
	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
	"vless-sw/udprelay"
)

// Dispatcher performs direct TCP and UDP outbound dialing.
type Dispatcher struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	DialTimeout time.Duration
	UDPRelay    *udprelay.Relay
	Outbound    Outbound
}

// Outbound owns destination dialing. Implementations can provide direct,
// deny-all, or chained routing without changing stream lifecycle handling.
type Outbound interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type FreedomOutbound struct{ Dialer *net.Dialer }

func (o FreedomOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := o.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	return dialer.DialContext(ctx, network, address)
}

type BlackholeOutbound struct{}

func (BlackholeOutbound) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("destination rejected by blackhole outbound")
}

// SWOutbound sends each destination connection through a new downstream SW
// tunnel. A connector can be provided by a client configured for that server.
type SWOutbound struct{ Connect session.Connector }

func (o SWOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("SW outbound currently supports TCP only")
	}
	if o.Connect == nil {
		return nil, errors.New("SW outbound connector is required")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("SW outbound destination port is invalid")
	}
	tunnel, err := o.Connect(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := tunnel.Open(frame.Address{Command: frame.CommandTCP, Host: host, Port: uint16(port)})
	if err != nil {
		_ = tunnel.Close()
		return nil, err
	}
	return &tunnelConn{Stream: stream, tunnel: tunnel}, nil
}

type tunnelConn struct {
	*mux.Stream
	tunnel session.Tunnel
	close  sync.Once
}

func (c *tunnelConn) Close() error {
	var err error
	c.close.Do(func() {
		err = c.Stream.Close()
		if tunnelErr := c.tunnel.Close(); err == nil {
			err = tunnelErr
		}
	})
	return err
}

func (c *tunnelConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *tunnelConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }
func (c *tunnelConn) SetDeadline(time.Time) error {
	return errors.New("deadlines are unsupported on SW tunnel streams")
}
func (c *tunnelConn) SetReadDeadline(time.Time) error {
	return errors.New("deadlines are unsupported on SW tunnel streams")
}
func (c *tunnelConn) SetWriteDeadline(time.Time) error {
	return errors.New("deadlines are unsupported on SW tunnel streams")
}

// ChainOutbound tries outbound handlers in order and returns the first
// successful connection. Use SWOutbound to add an SW-to-SW hop.
type ChainOutbound []Outbound

func (c ChainOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var errs []error
	for _, outbound := range c {
		if outbound == nil {
			continue
		}
		conn, err := outbound.DialContext(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil, errors.New("outbound chain is empty")
	}
	return nil, errors.Join(errs...)
}

func (d *Dispatcher) Serve(tunnel *mux.Mux) error {
	var handlers sync.WaitGroup
	for {
		stream, err := tunnel.Accept()
		if err != nil {
			// The transport handler must remain alive until every outbound copy
			// goroutine has stopped writing to its stream. This matters for HTTP/2,
			// whose ResponseWriter panics if a stream write races handler return.
			handlers.Wait()
			if errors.Is(err, mux.ErrClosed) {
				return nil
			}
			return err
		}
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			d.handle(stream)
		}()
	}
}

func (d *Dispatcher) handle(stream *mux.Stream) {
	if _, drop := d.Outbound.(BlackholeOutbound); drop {
		_ = stream.Close()
		return
	}
	if stream.Address().Command == frame.CommandUDP {
		relay := d.UDPRelay
		if relay == nil {
			relay = &udprelay.Relay{}
		}
		if d.Outbound != nil {
			relay.DialContext = d.Outbound.DialContext
		}
		relay.Handle(stream)
		_ = stream.Close()
		return
	}
	if stream.Address().Command != frame.CommandTCP {
		_ = stream.Close()
		return
	}
	dial := d.DialContext
	if d.Outbound != nil {
		dial = d.Outbound.DialContext
	}
	if dial == nil {
		dial = (FreedomOutbound{}).DialContext
	}
	timeout := d.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	connection, err := dial(ctx, "tcp", stream.Address().NetworkAddress())
	cancel()
	if err != nil {
		_ = stream.Close()
		return
	}
	defer connection.Close()
	defer stream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(connection, stream)
		if half, ok := connection.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, connection)
		_ = stream.CloseWrite()
	}()
	wg.Wait()
}
