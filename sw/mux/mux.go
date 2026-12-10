// Package mux multiplexes logical streams over one encrypted SW connection.
package mux

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"vless-sw/sw/frame"
)

var (
	ErrClosed         = errors.New("SW multiplexer is closed")
	ErrStreamClosed   = errors.New("SW stream is closed")
	ErrTooManyStreams = errors.New("SW active stream limit reached")
	ErrRawIdentity    = errors.New("VLESS_RAW identity does not match the SW session")
)

type streamEvent struct {
	data []byte
	eof  bool
}

// Stream is an ordered reliable logical byte stream.
type Stream struct {
	mux         *Mux
	id          uint32
	address     frame.Address
	raw         bool
	events      chan streamEvent
	closed      chan struct{}
	closeOnce   sync.Once
	readBuf     []byte
	writeMu     sync.Mutex
	writeClosed bool
}

func (s *Stream) ID() uint32             { return s.id }
func (s *Stream) Address() frame.Address { return s.address }

// Raw reports whether the stream was opened by VLESS_RAW and therefore speaks
// VLESS response and UDP-over-TCP framing instead of native SW semantics.
func (s *Stream) Raw() bool { return s.raw }

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(s.readBuf) == 0 {
		select {
		case event := <-s.events:
			if event.eof {
				return 0, io.EOF
			}
			s.readBuf = event.data
		case <-s.closed:
			return 0, io.EOF
		case <-s.mux.done:
			return 0, io.EOF
		}
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return 0, ErrStreamClosed
	}
	original := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > frame.MaxPayloadSize {
			n = frame.MaxPayloadSize
		}
		if err := s.mux.send(frame.Frame{Type: frame.DATA, StreamID: s.id, Payload: p[:n]}); err != nil {
			return original - len(p), err
		}
		p = p[n:]
	}
	return original, nil
}

// CloseWrite closes only the local sending direction.
func (s *Stream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return nil
	}
	s.writeClosed = true
	return s.mux.send(frame.Frame{Type: frame.CLOSE, Flags: frame.FlagHalfClose, StreamID: s.id})
}

func (s *Stream) Close() error {
	s.writeMu.Lock()
	if s.writeClosed {
		s.writeMu.Unlock()
		s.mux.remove(s.id)
		return nil
	}
	s.writeClosed = true
	s.writeMu.Unlock()
	err := s.mux.send(frame.Frame{Type: frame.CLOSE, StreamID: s.id})
	s.mux.remove(s.id)
	return err
}

// FrameConn is implemented by reliable stream and datagram frame connections.
type FrameConn interface {
	WriteFrame(frame.Frame) error
	ReadFrame() (frame.Frame, error)
	Close() error
}

// Mux owns the single frame read loop and all logical streams.
type Mux struct {
	conn       FrameConn
	client     bool
	max        int
	user       [8]byte
	quota      *StreamQuota
	rawVerify  func(uuid [16]byte) bool
	nextID     uint32
	mu         sync.Mutex
	streams    map[uint32]*Stream
	incoming   chan *Stream
	done       chan struct{}
	closeOnce  sync.Once
	errMu      sync.Mutex
	err        error
	reassembly frame.Reassembler
}

func New(conn FrameConn, client bool, maxStreams int) (*Mux, error) {
	return NewWithQuota(conn, client, maxStreams, [8]byte{}, nil)
}

func NewWithQuota(conn FrameConn, client bool, maxStreams int, user [8]byte, quota *StreamQuota) (*Mux, error) {
	if conn == nil {
		return nil, errors.New("nil frame connection")
	}
	if maxStreams <= 0 {
		maxStreams = 256
	}
	next := uint32(2)
	if client {
		next = 1
	}
	return &Mux{
		conn:     conn,
		client:   client,
		max:      maxStreams,
		user:     user,
		quota:    quota,
		nextID:   next,
		streams:  make(map[uint32]*Stream),
		incoming: make(chan *Stream, 32),
		done:     make(chan struct{}),
	}, nil
}

// AcceptRaw enables incoming VLESS_RAW streams whose UUID passes verify. It
// must be called before Serve; without it VLESS_RAW terminates the tunnel.
func (m *Mux) AcceptRaw(verify func(uuid [16]byte) bool) { m.rawVerify = verify }

// Serve reads records until the transport fails or Close is called.
func (m *Mux) Serve() error {
	err := m.readLoop()
	m.shutdown(err)
	return err
}

func (m *Mux) Done() <-chan struct{} { return m.done }

func (m *Mux) Err() error {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	return m.err
}

func (m *Mux) Close() error {
	m.shutdown(ErrClosed)
	return m.conn.Close()
}

func (m *Mux) Accept() (*Stream, error) {
	select {
	case stream := <-m.incoming:
		return stream, nil
	case <-m.done:
		return nil, ErrClosed
	}
}

func (m *Mux) Open(address frame.Address) (*Stream, error) {
	payload, err := address.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return m.open(frame.OPEN, address, payload)
}

// OpenRaw opens a stream with a complete VLESS request instead of SW addressing.
func (m *Mux) OpenRaw(request frame.RawRequest) (*Stream, error) {
	payload, err := request.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return m.open(frame.VLESS_RAW, request.Address, payload)
}

func (m *Mux) open(kind frame.Type, address frame.Address, payload []byte) (*Stream, error) {
	stream, err := m.openStream(address)
	if err != nil {
		return nil, err
	}
	stream.raw = kind == frame.VLESS_RAW
	if err := m.send(frame.Frame{Type: kind, StreamID: stream.id, Payload: payload}); err != nil {
		m.remove(stream.id)
		return nil, err
	}
	return stream, nil
}

func (m *Mux) openStream(address frame.Address) (*Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.streams) >= m.max {
		return nil, ErrTooManyStreams
	}
	select {
	case <-m.done:
		return nil, ErrClosed
	default:
	}
	id := m.nextID
	for attempts := 0; attempts < m.max; attempts++ {
		if id != 0 && m.streams[id] == nil {
			break
		}
		id += 2
		if id < 2 {
			id = 2
			if m.client {
				id = 1
			}
		}
	}
	if id == 0 || m.streams[id] != nil {
		return nil, ErrTooManyStreams
	}
	if !m.quota.Acquire(m.user, m.max) {
		return nil, ErrTooManyStreams
	}
	m.nextID = id + 2
	if m.nextID < 2 {
		m.nextID = 2
		if m.client {
			m.nextID = 1
		}
	}
	stream := &Stream{mux: m, id: id, address: address, events: make(chan streamEvent, 32), closed: make(chan struct{})}
	m.streams[id] = stream
	return stream, nil
}

func (m *Mux) send(f frame.Frame) error {
	select {
	case <-m.done:
		return ErrClosed
	default:
	}
	parts, err := frame.Fragment(f)
	if err != nil {
		return err
	}
	for _, part := range parts {
		if err := m.conn.WriteFrame(part); err != nil {
			return err
		}
	}
	return nil
}

func (m *Mux) readLoop() error {
	for {
		f, err := m.conn.ReadFrame()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return nil
			}
			return err
		}
		complete, ok, err := m.reassembly.Push(f)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		switch complete.Type {
		case frame.OPEN:
			if err := m.handleOpen(complete); err != nil {
				return err
			}
		case frame.DATA, frame.UDP_DATAGRAM:
			m.withStream(complete.StreamID, func(stream *Stream) {
				stream.deliver(streamEvent{data: append([]byte(nil), complete.Payload...)})
			})
		case frame.CLOSE:
			m.handleClose(complete)
		case frame.PING:
			complete.Type = frame.PONG
			if err := m.send(complete); err != nil {
				return err
			}
		case frame.PONG, frame.PADDING:
			// Keepalive and cover records require no local action.
		case frame.VLESS_RAW:
			if err := m.handleRaw(complete); err != nil {
				return err
			}
		}
	}
}

func (m *Mux) handleOpen(f frame.Frame) error {
	address, err := frame.ParseAddress(f.Payload)
	if err != nil {
		return fmt.Errorf("invalid OPEN: %w", err)
	}
	return m.accept(f.StreamID, address, false)
}

func (m *Mux) handleRaw(f frame.Frame) error {
	if m.rawVerify == nil {
		return errors.New("VLESS_RAW is not accepted on this side of the tunnel")
	}
	request, err := frame.ParseRawRequest(f.Payload)
	if err != nil {
		return fmt.Errorf("invalid VLESS_RAW: %w", err)
	}
	if !m.rawVerify(request.UUID) {
		return ErrRawIdentity
	}
	return m.accept(f.StreamID, request.Address, true)
}

func (m *Mux) accept(id uint32, address frame.Address, raw bool) error {
	m.mu.Lock()
	if _, exists := m.streams[id]; exists {
		m.mu.Unlock()
		return nil
	}
	select {
	case <-m.done:
		m.mu.Unlock()
		return ErrClosed
	default:
	}
	if len(m.streams) >= m.max || !m.quota.Acquire(m.user, m.max) {
		m.mu.Unlock()
		return ErrTooManyStreams
	}
	stream := &Stream{mux: m, id: id, address: address, raw: raw, events: make(chan streamEvent, 32), closed: make(chan struct{})}
	m.streams[id] = stream
	m.mu.Unlock()
	select {
	case m.incoming <- stream:
		return nil
	case <-m.done:
		return ErrClosed
	}
}

func (m *Mux) handleClose(f frame.Frame) {
	m.withStream(f.StreamID, func(stream *Stream) {
		stream.deliver(streamEvent{eof: true})
	})
	if f.Flags&frame.FlagHalfClose == 0 {
		m.remove(f.StreamID)
	}
}

func (m *Mux) withStream(id uint32, fn func(*Stream)) {
	m.mu.Lock()
	stream := m.streams[id]
	m.mu.Unlock()
	if stream != nil {
		fn(stream)
	}
}

func (s *Stream) deliver(event streamEvent) {
	select {
	case s.events <- event:
	case <-s.closed:
	case <-s.mux.done:
	}
}

func (s *Stream) markClosed() {
	s.closeOnce.Do(func() { close(s.closed) })
}

func (m *Mux) remove(id uint32) {
	m.mu.Lock()
	stream, existed := m.streams[id]
	delete(m.streams, id)
	if existed {
		m.quota.Release(m.user)
	}
	m.mu.Unlock()
	if existed {
		stream.markClosed()
	}
}

func (m *Mux) shutdown(err error) {
	m.closeOnce.Do(func() {
		m.errMu.Lock()
		m.err = err
		m.errMu.Unlock()
		close(m.done)
		m.mu.Lock()
		for id, stream := range m.streams {
			delete(m.streams, id)
			m.quota.Release(m.user)
			stream.markClosed()
		}
		m.mu.Unlock()
	})
}
