// Package shaping adds web-sized padding, jitter and cover records to SW frames.
package shaping

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"vless-sw/sw/frame"
)

// Padder pads plaintext records to coarse web-like size classes.
type Padder struct {
	Mode string
	Max  int
}

func (p Padder) Pad(f frame.Frame) (frame.Frame, error) {
	if p.Mode == "off" {
		return f, nil
	}
	current := frame.HeaderSize + len(f.Payload) + len(f.Padding)
	target := frame.MaxRecordSize
	if p.Mode != "constant" {
		choice, err := randomByte()
		if err != nil {
			return f, err
		}
		switch {
		case choice < 153: // 60%
			target = 1400
		case choice < 230: // 30%
			target = 4096
		default: // 10%
			target = frame.MaxRecordSize
		}
	}
	if p.Max > 0 && target > p.Max {
		target = p.Max
	}
	if current >= target {
		return f, nil
	}
	padding := make([]byte, target-current)
	if _, err := rand.Read(padding); err != nil {
		return f, fmt.Errorf("generate SW padding: %w", err)
	}
	f.Padding = append(f.Padding, padding...)
	return f, nil
}

func randomByte() (byte, error) {
	var value [1]byte
	_, err := rand.Read(value[:])
	return value[0], err
}

func randomUint64() (uint64, error) {
	var value [8]byte
	_, err := rand.Read(value[:])
	return binary.BigEndian.Uint64(value[:]), err
}
