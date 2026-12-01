package crypto

import (
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	KeySize = 32
	IVSize  = 12
)

// DirectionKey contains the AEAD key and nonce prefix for one direction.
type DirectionKey struct {
	Key [KeySize]byte
	IV  [IVSize]byte
}

// TrafficKeys contains the bidirectional output of the SW v1 key schedule.
type TrafficKeys struct {
	ClientToServer DirectionKey
	ServerToClient DirectionKey
}

// DeriveTrafficKeys derives keys from X25519 output and the static secret.
func DeriveTrafficKeys(shared, static []byte, clientPublic, serverPublic []byte) (TrafficKeys, error) {
	var keys TrafficKeys
	if len(shared) != 32 || len(static) != SecretSize || len(clientPublic) != 32 || len(serverPublic) != 32 {
		return keys, errors.New("SW key schedule requires 32-byte shared secret, static secret and public keys")
	}
	publicTranscript := make([]byte, 0, 64)
	publicTranscript = append(publicTranscript, clientPublic...)
	publicTranscript = append(publicTranscript, serverPublic...)
	salt := sha256.Sum256(publicTranscript)
	ikm := make([]byte, 0, 64)
	ikm = append(ikm, shared...)
	ikm = append(ikm, static...)
	ck := hkdf.Extract(sha256.New, ikm, salt[:])
	clear(ikm)

	material := make([]byte, 2*KeySize+2*IVSize)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, ck, []byte("sw/v1 keys")), material); err != nil {
		return keys, err
	}
	defer clear(material)
	offset := 0
	copy(keys.ClientToServer.Key[:], material[offset:offset+KeySize])
	offset += KeySize
	copy(keys.ServerToClient.Key[:], material[offset:offset+KeySize])
	offset += KeySize
	copy(keys.ClientToServer.IV[:], material[offset:offset+IVSize])
	offset += IVSize
	copy(keys.ServerToClient.IV[:], material[offset:offset+IVSize])
	clear(ck)
	return keys, nil
}
