package socks5

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"vless-sw/sw/frame"
)

// handleUDP implements SOCKS5 UDP ASSOCIATE for the local VPN packet engine.
// A single SW UDP stream carries all destinations in this association.
func (s *Server) handleUDP(control net.Conn) {
	remote, ok := control.RemoteAddr().(*net.TCPAddr)
	if !ok || !remote.IP.IsLoopback() {
		_ = writeReply(control, 2)
		return
	}
	ip := net.IPv4(127, 0, 0, 1)
	if remote.IP.To4() == nil {
		ip = net.IPv6loopback
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		_ = writeReply(control, 1)
		return
	}
	defer udp.Close()
	stream, err := s.Tunnel.Open(frame.Address{Command: frame.CommandUDP, Host: "0.0.0.0", Port: 1})
	if err != nil {
		_ = writeReply(control, 1)
		return
	}
	defer stream.Close()
	address := udp.LocalAddr().(*net.UDPAddr)
	if err := writeUDPReply(control, address); err != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, control)
		_ = udp.Close()
		close(done)
	}()
	client := (*net.UDPAddr)(nil)
	var clientMu sync.RWMutex
	go func() {
		for {
			address, data, err := stream.ReadDatagram()
			if err != nil {
				_ = udp.Close()
				return
			}
			clientMu.RLock()
			peer := client
			clientMu.RUnlock()
			if peer == nil {
				continue
			}
			packet, err := encodeUDP(address, data)
			if err == nil {
				_, _ = udp.WriteToUDP(packet, peer)
			}
		}
	}()
	buffer := make([]byte, 65535)
	for {
		n, source, err := udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		clientMu.RLock()
		peer := client
		clientMu.RUnlock()
		if !source.IP.Equal(remote.IP) || (peer != nil && peer.Port != source.Port) {
			continue
		}
		destination, payload, err := decodeUDP(buffer[:n])
		if err != nil {
			continue
		}
		if peer == nil {
			clientMu.Lock()
			client = source
			clientMu.Unlock()
		}
		if err := stream.WriteDatagram(destination.Host, destination.Port, payload); err != nil {
			return
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

func writeUDPReply(w io.Writer, address *net.UDPAddr) error {
	ip := address.IP.To4()
	packet := []byte{5, 0, 0, 1}
	if ip == nil {
		ip = address.IP.To16()
		packet[3] = 4
	}
	packet = append(packet, ip...)
	packet = binary.BigEndian.AppendUint16(packet, uint16(address.Port))
	_, err := w.Write(packet)
	return err
}

func decodeUDP(packet []byte) (frame.Address, []byte, error) {
	var address frame.Address
	if len(packet) < 10 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return address, nil, errors.New("invalid SOCKS5 UDP header or fragment")
	}
	index := 4
	switch packet[3] {
	case 1:
		if len(packet) < index+4+2 {
			return address, nil, io.ErrUnexpectedEOF
		}
		address.Host = net.IP(packet[index : index+4]).String()
		index += 4
	case 3:
		if len(packet) < index+1 {
			return address, nil, io.ErrUnexpectedEOF
		}
		length := int(packet[index])
		index++
		if length == 0 || len(packet) < index+length+2 {
			return address, nil, io.ErrUnexpectedEOF
		}
		address.Host = string(packet[index : index+length])
		index += length
	case 4:
		if len(packet) < index+16+2 {
			return address, nil, io.ErrUnexpectedEOF
		}
		address.Host = net.IP(packet[index : index+16]).String()
		index += 16
	default:
		return address, nil, errors.New("invalid SOCKS5 UDP address type")
	}
	address.Port = binary.BigEndian.Uint16(packet[index : index+2])
	if address.Port == 0 {
		return address, nil, errors.New("zero SOCKS5 UDP port")
	}
	address.Command = frame.CommandUDP
	return address, packet[index+2:], nil
}

func encodeUDP(address frame.Address, payload []byte) ([]byte, error) {
	packet := []byte{0, 0, 0}
	if ip := net.ParseIP(address.Host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			packet = append(packet, 1)
			packet = append(packet, ipv4...)
		} else {
			packet = append(packet, 4)
			packet = append(packet, ip.To16()...)
		}
	} else {
		if len(address.Host) == 0 || len(address.Host) > 255 {
			return nil, errors.New("invalid SOCKS5 UDP host")
		}
		packet = append(packet, 3, byte(len(address.Host)))
		packet = append(packet, address.Host...)
	}
	packet = binary.BigEndian.AppendUint16(packet, address.Port)
	packet = append(packet, payload...)
	return packet, nil
}

