// Package frame implements SW v1 plaintext and encrypted record framing.
package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	HeaderSize     = 12
	MaxRecordSize  = 16 * 1024
	MaxPayloadSize = MaxRecordSize - HeaderSize
	MaxMessageSize = 16 * 1024 * 1024

	FlagMore      = 0x01
	FlagHalfClose = 0x02
)

type Type byte

const (
	OPEN Type = iota
	DATA
	UDP_DATAGRAM
	PING
	PONG
	PADDING
	CLOSE
	VLESS_RAW
)

func (t Type) Valid() bool { return t <= VLESS_RAW }

// Frame is the decrypted representation of one SW record.
type Frame struct {
	Type     Type
	Flags    byte
	StreamID uint32
	Payload  []byte
	Padding  []byte
}

func (f Frame) MarshalBinary() ([]byte, error) {
	if !f.Type.Valid() {
		return nil, fmt.Errorf("invalid SW frame type %d", f.Type)
	}
	if len(f.Payload) > MaxPayloadSize || len(f.Padding) > MaxRecordSize {
		return nil, errors.New("SW frame payload or padding is too large")
	}
	total := HeaderSize + len(f.Payload) + len(f.Padding)
	if total > MaxRecordSize {
		return nil, errors.New("SW frame exceeds 16384-byte plaintext limit")
	}
	out := make([]byte, total)
	out[0], out[1] = byte(f.Type), f.Flags
	binary.BigEndian.PutUint32(out[2:6], f.StreamID)
	binary.BigEndian.PutUint32(out[6:10], uint32(len(f.Payload)))
	binary.BigEndian.PutUint16(out[10:12], uint16(len(f.Padding)))
	copy(out[HeaderSize:], f.Payload)
	copy(out[HeaderSize+len(f.Payload):], f.Padding)
	return out, nil
}

func Parse(data []byte) (Frame, error) {
	var f Frame
	if len(data) < HeaderSize || len(data) > MaxRecordSize {
		return f, errors.New("invalid SW plaintext record size")
	}
	f.Type, f.Flags = Type(data[0]), data[1]
	if !f.Type.Valid() {
		return f, fmt.Errorf("invalid SW frame type %d", data[0])
	}
	f.StreamID = binary.BigEndian.Uint32(data[2:6])
	payloadLen := uint64(binary.BigEndian.Uint32(data[6:10]))
	padLen := uint64(binary.BigEndian.Uint16(data[10:12]))
	if payloadLen+padLen+HeaderSize != uint64(len(data)) {
		return f, errors.New("SW frame lengths do not match record size")
	}
	payloadEnd := HeaderSize + int(payloadLen)
	f.Payload = append([]byte(nil), data[HeaderSize:payloadEnd]...)
	f.Padding = append([]byte(nil), data[payloadEnd:]...)
	return f, nil
}

// Fragment splits an oversized logical message into ordered SW records.
func Fragment(f Frame) ([]Frame, error) {
	return FragmentLimit(f, MaxPayloadSize)
}

// FragmentLimit splits a message so every plaintext record fits maxPayload.
func FragmentLimit(f Frame, maxPayload int) ([]Frame, error) {
	if maxPayload < 1 || maxPayload > MaxPayloadSize {
		return nil, errors.New("invalid SW fragment payload limit")
	}
	if len(f.Payload) == 0 && len(f.Padding) <= maxPayload {
		return []Frame{f}, nil
	}
	if len(f.Payload) > MaxMessageSize {
		return nil, errors.New("logical SW message exceeds reassembly limit")
	}
	if len(f.Padding) >= maxPayload {
		return nil, errors.New("padding leaves no room for fragmented payload")
	}
	var parts []Frame
	for offset := 0; offset < len(f.Payload) || (offset == 0 && len(f.Payload) == 0); {
		end := offset + maxPayload - len(f.Padding)
		if end > len(f.Payload) {
			end = len(f.Payload)
		}
		part := Frame{
			Type:     f.Type,
			Flags:    f.Flags | FlagMore,
			StreamID: f.StreamID,
			Payload:  append([]byte(nil), f.Payload[offset:end]...),
			Padding:  append([]byte(nil), f.Padding...),
		}
		if end == len(f.Payload) {
			part.Flags &^= FlagMore
		}
		parts = append(parts, part)
		offset = end
		if len(f.Payload) == 0 {
			break
		}
	}
	return parts, nil
}

type assembly struct {
	typ    Type
	flags  byte
	buffer []byte
}

// Reassembler reconstructs fragmented messages independently per stream.
type Reassembler struct {
	pending map[uint32]assembly
}

func (r *Reassembler) Push(f Frame) (Frame, bool, error) {
	if f.Flags&FlagMore == 0 {
		if pending, ok := r.pending[f.StreamID]; ok {
			if pending.typ != f.Type {
				return Frame{}, false, errors.New("SW fragment type changed")
			}
			if len(pending.buffer)+len(f.Payload) > MaxMessageSize {
				return Frame{}, false, errors.New("SW reassembled message is too large")
			}
			delete(r.pending, f.StreamID)
			payload := append(pending.buffer, f.Payload...)
			return Frame{Type: f.Type, Flags: f.Flags, StreamID: f.StreamID, Payload: payload}, true, nil
		}
		return f, true, nil
	}
	if pending, ok := r.pending[f.StreamID]; ok {
		if pending.typ != f.Type {
			return Frame{}, false, errors.New("SW fragment type changed")
		}
		if len(pending.buffer)+len(f.Payload) > MaxMessageSize {
			return Frame{}, false, errors.New("SW reassembled message is too large")
		}
		pending.buffer = append(pending.buffer, f.Payload...)
		r.pending[f.StreamID] = pending
		return Frame{}, false, nil
	}
	if r.pending == nil {
		r.pending = make(map[uint32]assembly)
	}
	r.pending[f.StreamID] = assembly{typ: f.Type, flags: f.Flags, buffer: append([]byte(nil), f.Payload...)}
	return Frame{}, false, nil
}
