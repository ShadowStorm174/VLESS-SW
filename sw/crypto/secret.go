// Package crypto implements the transport-independent SW v1 cryptographic primitives.
package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const SecretSize = 32

// SecretFromUUID derives the static client secret specified by SW v1.
func SecretFromUUID(value string) ([SecretSize]byte, error) {
	uuid, err := ParseUUID(value)
	if err != nil {
		return [SecretSize]byte{}, err
	}
	return SecretFromUUIDBytes(uuid), nil
}

// SecretFromUUIDBytes derives the static client secret from a binary UUID.
func SecretFromUUIDBytes(uuid [16]byte) [SecretSize]byte {
	digest := sha256.Sum256(uuid[:])
	secret := hkdf.Extract(sha256.New, digest[:], []byte("VLESS-SW/v1"))
	var result [SecretSize]byte
	copy(result[:], secret)
	return result
}

// ParseUUID parses a canonical RFC 4122 UUID without adding a dependency.
func ParseUUID(value string) ([16]byte, error) {
	var uuid [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return uuid, errors.New("UUID must use canonical 8-4-4-4-12 form")
	}
	compact := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(compact)
	if err != nil {
		return uuid, fmt.Errorf("invalid UUID: %w", err)
	}
	copy(uuid[:], decoded)
	return uuid, nil
}

// ClientIndex returns the public eight-byte lookup index for a static secret.
func ClientIndex(secret [SecretSize]byte) [8]byte {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte("client-index"))
	var index [8]byte
	copy(index[:], mac.Sum(nil))
	return index
}

// AuthKey derives the handshake authentication key.
func AuthKey(secret [SecretSize]byte) [SecretSize]byte {
	return expandKey(secret[:], "sw/v1 auth")
}

func expandKey(secret []byte, info string) [SecretSize]byte {
	var key [SecretSize]byte
	_, _ = hkdf.Expand(sha256.New, secret, []byte(info)).Read(key[:])
	return key
}

// AuthMAC computes a truncated SW handshake authenticator.
func AuthMAC(key [SecretSize]byte, parts ...[]byte) [16]byte {
	mac := hmac.New(sha256.New, key[:])
	for _, part := range parts {
		_, _ = mac.Write(part)
	}
	var result [16]byte
	copy(result[:], mac.Sum(nil))
	return result
}
