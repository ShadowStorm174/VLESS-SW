package handshake

import (
	"sync"

	swcrypto "vless-sw/sw/crypto"
)

// SecretStore locates static secrets by their public client index.
type SecretStore interface {
	Secret(index [8]byte) (secret [swcrypto.SecretSize]byte, ok bool)
}

// MemoryStore is a concurrency-safe in-memory SecretStore.
type MemoryStore struct {
	mu      sync.RWMutex
	secrets map[[8]byte][swcrypto.SecretSize]byte
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{secrets: make(map[[8]byte][swcrypto.SecretSize]byte)}
}

func (s *MemoryStore) AddUUID(uuid string) ([8]byte, error) {
	secret, err := swcrypto.SecretFromUUID(uuid)
	if err != nil {
		return [8]byte{}, err
	}
	index := swcrypto.ClientIndex(secret)
	s.mu.Lock()
	s.secrets[index] = secret
	s.mu.Unlock()
	return index, nil
}

func (s *MemoryStore) Delete(index [8]byte) {
	s.mu.Lock()
	delete(s.secrets, index)
	s.mu.Unlock()
}

func (s *MemoryStore) Secret(index [8]byte) ([swcrypto.SecretSize]byte, bool) {
	s.mu.RLock()
	secret, ok := s.secrets[index]
	s.mu.RUnlock()
	return secret, ok
}
