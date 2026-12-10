package mux

import (
	"errors"
	"io"

	"vless-sw/sw/frame"
)

// WriteDatagram preserves one UDP association and payload in one logical frame.
func (s *Stream) WriteDatagram(host string, port uint16, data []byte) error {
	payload, err := frame.EncodeUDPDatagram(host, port, data)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return ErrStreamClosed
	}
	return s.mux.send(frame.Frame{Type: frame.UDP_DATAGRAM, StreamID: s.id, Payload: payload})
}

// ReadDatagram reads one UDP message without mixing its byte-stream and
// datagram APIs. A single reassembled frame always produces one datagram.
func (s *Stream) ReadDatagram() (frame.Address, []byte, error) {
	if len(s.readBuf) != 0 {
		return frame.Address{}, nil, errors.New("cannot read a datagram after buffered stream data")
	}
	select {
	case event := <-s.events:
		if event.eof {
			return frame.Address{}, nil, io.EOF
		}
		return frame.DecodeUDPDatagram(event.data)
	case <-s.closed:
		return frame.Address{}, nil, io.EOF
	case <-s.mux.done:
		return frame.Address{}, nil, io.EOF
	}
}
