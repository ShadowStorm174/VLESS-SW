package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadServerForEdit loads a server file without requiring a non-empty user list.
// It is intended for offline user-management commands; serving still uses LoadServer.
func LoadServerForEdit(path string) (Server, error) {
	var cfg Server
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	cfg.setDefaults()
	return cfg, nil
}

// SaveServer atomically replaces a server configuration with restrictive permissions.
func SaveServer(path string, cfg Server) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".sw-server-*.yaml")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func GenerateUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40 // RFC 4122 version 4.
	value[8] = value[8]&0x3f | 0x80 // RFC 4122 variant.
	encoded := hex.EncodeToString(value[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32], nil
}

func (s *Server) AddUser(uuid, rate string) error {
	if err := validateUUID(uuid); err != nil {
		return err
	}
	if rate != "" {
		if _, err := ParseBitRate(rate); err != nil {
			return err
		}
	}
	for _, user := range s.Users {
		if strings.EqualFold(user.UUID, uuid) {
			return errors.New("user already exists")
		}
	}
	s.Users = append(s.Users, User{UUID: strings.ToLower(uuid), Rate: rate})
	return nil
}

func (s *Server) DeleteUser(uuid string) error {
	if err := validateUUID(uuid); err != nil {
		return err
	}
	for i, user := range s.Users {
		if strings.EqualFold(user.UUID, uuid) {
			s.Users = append(s.Users[:i], s.Users[i+1:]...)
			return nil
		}
	}
	return errors.New("user not found")
}

func (s Server) HasUser(uuid string) bool {
	for _, user := range s.Users {
		if strings.EqualFold(user.UUID, uuid) {
			return true
		}
	}
	return false
}

// ClientForUser generates a safe h2 client profile from server identity data.
func (s Server) ClientForUser(uuid, publicAddress string) (Client, error) {
	var client Client
	if !s.HasUser(uuid) {
		return client, errors.New("user not found")
	}
	if err := validateHostPort(publicAddress); err != nil {
		return client, fmt.Errorf("public server address: %w", err)
	}
	if len(s.Certs) == 0 {
		return client, errors.New("at least one certificate is required")
	}
	client = Client{
		Server:  publicAddress,
		UUID:    strings.ToLower(uuid),
		SNI:     s.Certs[0].SNI,
		Profile: "chrome_131",
		Carrier: CarrierH2Tunnel,
		Shaping: s.Shaping,
	}
	client.setDefaults()
	return client, client.Validate()
}
