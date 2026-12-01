package front

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	quicgo "github.com/quic-go/quic-go"

	quiccarrier "vless-sw/carrier/quic"
	swcrypto "vless-sw/sw/crypto"
	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

func (s *Server) ListenAndServeQUIC(ctx context.Context) error {
	tlsConfig := s.TLSConfig.Clone()
	tlsConfig.NextProtos = []string{"h3"}
	listener, err := quicgo.ListenAddr(s.Config.Listen, tlsConfig, serverQUICConfig())
	if err != nil {
		return err
	}
	return s.ServeQUIC(ctx, listener)
}

// ListenQUIC binds an existing UDP socket for tests and embedded deployments.
func (s *Server) ListenQUIC(packet net.PacketConn) (*quicgo.Listener, error) {
	tlsConfig := s.TLSConfig.Clone()
	tlsConfig.NextProtos = []string{"h3"}
	return quicgo.Listen(packet, tlsConfig, serverQUICConfig())
}

func serverQUICConfig() *quicgo.Config {
	return quiccarrier.ChromeConfig()
}

func (s *Server) ServeQUIC(ctx context.Context, listener *quicgo.Listener) error {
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
		connection, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serveQUICConnection(connection)
	}
}

func (s *Server) serveQUICConnection(connection *quicgo.Conn) {
	defer connection.CloseWithError(0, "")
	if !s.allowHandshake(connection.RemoteAddr().String()) {
		return
	}
	timeout := s.HandshakeTimeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	control, err := connection.AcceptStream(ctx)
	cancel()
	if err != nil {
		return
	}
	_ = control.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	session, err := s.newHandshake().Handshake(control)
	s.waitHandshake(start)
	if err != nil {
		return
	}
	var mode [1]byte
	if _, err := io.ReadFull(control, mode[:]); err != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})
	var frames mux.FrameConn
	switch mode[0] {
	case quiccarrier.ModeStream:
		frames, err = frame.NewConn(control, session.Send, session.Receive)
	case quiccarrier.ModeDatagram:
		state := connection.ConnectionState()
		if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
			return
		}
		sendKey, receiveKey := swcrypto.DeriveDatagramKeys(session.Keys, false)
		var send, receive *swcrypto.RecordCipher
		send, err = swcrypto.NewDirectionCipher(sendKey)
		if err == nil {
			receive, err = swcrypto.NewDirectionCipher(receiveKey)
		}
		if err == nil {
			frames, err = frame.NewPacketConn(connection.Context(), connection, send, receive)
		}
	default:
		return
	}
	if err != nil {
		return
	}
	s.serveFrames(frames, session)
}
