package crypto

import (
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveDatagramKeys domain-separates QUIC DATAGRAM records from the reliable
// handshake/control stream so their nonce spaces can never overlap.
func DeriveDatagramKeys(keys TrafficKeys, client bool) (DirectionKey, DirectionKey) {
	sendBase, receiveBase := keys.ServerToClient, keys.ClientToServer
	sendInfo, receiveInfo := "sw/v1 quic datagram s2c", "sw/v1 quic datagram c2s"
	if client {
		sendBase, receiveBase = keys.ClientToServer, keys.ServerToClient
		sendInfo, receiveInfo = receiveInfo, sendInfo
	}
	return expandDatagramDirection(sendBase, sendInfo), expandDatagramDirection(receiveBase, receiveInfo)
}

func expandDatagramDirection(base DirectionKey, info string) DirectionKey {
	material := make([]byte, KeySize+IVSize)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, base.Key[:], []byte(info)), material)
	var direction DirectionKey
	copy(direction.Key[:], material[:KeySize])
	copy(direction.IV[:], material[KeySize:])
	clear(material)
	return direction
}
