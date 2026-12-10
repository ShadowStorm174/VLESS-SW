// Package config loads and validates SW client and server YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	CarrierH2Tunnel     = "h2-tunnel"
	CarrierRawStream    = "raw-stream"
	CarrierQUICStream   = "quic-stream"
	CarrierQUICDatagram = "quic-datagram"
)

type Client struct {
	Mode           string     `yaml:"mode" json:"mode"`
	Server         string     `yaml:"server" json:"server"`
	UUID           string     `yaml:"uuid" json:"uuid"`
	LocalVLESSUUID string     `yaml:"local_vless_uuid,omitempty" json:"local_vless_uuid,omitempty"`
	SNI            string     `yaml:"sni" json:"sni"`
	Profile        string     `yaml:"profile" json:"profile"`
	Carrier        string     `yaml:"carrier" json:"carrier"`
	Fallbacks      []Fallback `yaml:"fallbacks" json:"fallbacks,omitempty"`
	Shaping        Shaping    `yaml:"shaping" json:"shaping"`
	CDN            CDN        `yaml:"cdn" json:"cdn"`
}

type Fallback struct {
	SNI     string `yaml:"sni" json:"sni"`
	Carrier string `yaml:"carrier" json:"carrier"`
}

type Shaping struct {
	Padding       string `yaml:"padding" json:"padding"`
	Cover         string `yaml:"cover" json:"cover"`
	SessionRotate string `yaml:"session_rotate,omitempty" json:"session_rotate,omitempty"`
	RateCap       string `yaml:"rate_cap,omitempty" json:"rate_cap,omitempty"`
	HeavyProfile  string `yaml:"heavy_profile,omitempty" json:"heavy_profile,omitempty"`
}

type CDN struct {
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty"`
	ECH      bool   `yaml:"ech" json:"ech"`
}

type Server struct {
	Listen        string        `yaml:"listen" json:"listen"`
	Outbound      string        `yaml:"outbound,omitempty" json:"outbound,omitempty"`
	OutboundChain []OutboundHop `yaml:"outbound_chain,omitempty" json:"outbound_chain,omitempty"`
	Certs         []Certificate `yaml:"certs" json:"certs"`
	Users         []User        `yaml:"users" json:"users"`
	DecoyRoot     string        `yaml:"decoy_root" json:"decoy_root"`
	Limits        Limits        `yaml:"limits" json:"limits"`
	Shaping       Shaping       `yaml:"shaping" json:"shaping"`
	TicketEpoch   uint32        `yaml:"ticket_epoch,omitempty" json:"ticket_epoch,omitempty"`
}

type OutboundHop struct {
	Type         string `yaml:"type" json:"type"`
	ClientConfig string `yaml:"client_config,omitempty" json:"client_config,omitempty"`
}

type Certificate struct {
	SNI  string `yaml:"sni" json:"sni"`
	Cert string `yaml:"cert" json:"cert"`
	Key  string `yaml:"key" json:"key"`
}

type User struct {
	UUID string `yaml:"uuid" json:"uuid"`
	Rate string `yaml:"rate" json:"rate,omitempty"`
}

type Limits struct {
	HandshakesPerIP   string `yaml:"handshakes_per_ip" json:"handshakes_per_ip"`
	MaxStreamsPerUser int    `yaml:"max_streams_per_user" json:"max_streams_per_user"`
}

func LoadClient(path string) (Client, error) {
	var cfg Client
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	cfg.setDefaults()
	return cfg, cfg.Validate()
}

func LoadServer(path string) (Server, error) {
	var cfg Server
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	cfg.setDefaults()
	return cfg, cfg.Validate()
}

func DecodeClient(r io.Reader) (Client, error) {
	var cfg Client
	if err := decode(r, &cfg); err != nil {
		return cfg, err
	}
	cfg.setDefaults()
	return cfg, cfg.Validate()
}

func DecodeServer(r io.Reader) (Server, error) {
	var cfg Server
	if err := decode(r, &cfg); err != nil {
		return cfg, err
	}
	cfg.setDefaults()
	return cfg, cfg.Validate()
}

func load(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	if err := decode(f, dst); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func decode(r io.Reader, dst any) error {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple YAML documents are not supported")
		}
		return err
	}
	return nil
}

// SetDefaults normalizes a programmatically constructed client configuration.
func (c *Client) SetDefaults() { c.setDefaults() }

func (c *Client) setDefaults() {
	if c.Mode == "" {
		c.Mode = "balanced"
	}
	if c.Carrier == "" {
		c.Carrier = CarrierH2Tunnel
	}
	if c.Profile == "" {
		c.Profile = "chrome_131"
	}
	if c.Shaping.Padding == "" {
		c.Shaping.Padding = "adaptive"
	}
	if c.Shaping.Cover == "" {
		if c.Mode == "paranoid" {
			c.Shaping.Cover = "aggressive"
		} else {
			c.Shaping.Cover = "lite"
		}
	}
	if c.Mode == "paranoid" {
		if c.Shaping.SessionRotate == "" {
			c.Shaping.SessionRotate = "2-10m"
		}
		if c.Shaping.RateCap == "" {
			c.Shaping.RateCap = "30mbps"
		}
		if c.Shaping.HeavyProfile == "" {
			c.Shaping.HeavyProfile = "video"
		}
	}
	for i := range c.Fallbacks {
		if c.Fallbacks[i].Carrier == "" {
			c.Fallbacks[i].Carrier = c.Carrier
		}
	}
}

func (c Client) Validate() error {
	var errs []error
	if err := validateHostPort(c.Server); err != nil {
		errs = append(errs, fmt.Errorf("server: %w", err))
	}
	if err := validateUUID(c.UUID); err != nil {
		errs = append(errs, err)
	}
	if !validHost(c.SNI) {
		errs = append(errs, errors.New("sni is required and must not contain a port"))
	}
	if !oneOf(c.Mode, "paranoid", "balanced", "fast") {
		errs = append(errs, fmt.Errorf("unsupported mode %q", c.Mode))
	}
	if !oneOf(c.Carrier, CarrierH2Tunnel, CarrierRawStream, CarrierQUICStream, CarrierQUICDatagram) {
		errs = append(errs, fmt.Errorf("unsupported carrier %q", c.Carrier))
	}
	if !oneOf(c.Shaping.Padding, "adaptive", "constant", "off") {
		errs = append(errs, fmt.Errorf("unsupported shaping.padding %q", c.Shaping.Padding))
	}
	if !oneOf(c.Shaping.Cover, "lite", "aggressive", "off") {
		errs = append(errs, fmt.Errorf("unsupported shaping.cover %q", c.Shaping.Cover))
	}
	if c.Shaping.SessionRotate != "" && c.Shaping.SessionRotate != "off" {
		if _, _, err := ParseDurationRange(c.Shaping.SessionRotate); err != nil {
			errs = append(errs, fmt.Errorf("shaping.session_rotate: %w", err))
		}
	}
	if c.Shaping.RateCap != "" {
		if _, err := ParseBitRate(c.Shaping.RateCap); err != nil {
			errs = append(errs, fmt.Errorf("shaping.rate_cap: %w", err))
		}
	}
	if c.Shaping.HeavyProfile != "" && c.Shaping.HeavyProfile != "video" {
		errs = append(errs, fmt.Errorf("unsupported shaping.heavy_profile %q", c.Shaping.HeavyProfile))
	}
	if c.CDN.ECH {
		errs = append(errs, errors.New("cdn.ech is not supported; keep ECH disabled"))
	}
	if c.Mode == "paranoid" {
		if c.Carrier != CarrierH2Tunnel {
			errs = append(errs, errors.New("paranoid mode requires carrier h2-tunnel"))
		}
		if c.Shaping.Cover != "aggressive" {
			errs = append(errs, errors.New("paranoid mode requires shaping.cover aggressive"))
		}
		if c.CDN.Provider == "" {
			errs = append(errs, errors.New("paranoid mode requires cdn.provider"))
		}
	}
	for i, fb := range c.Fallbacks {
		if !validHost(fb.SNI) {
			errs = append(errs, fmt.Errorf("fallbacks[%d].sni is invalid", i))
		}
		if !oneOf(fb.Carrier, CarrierH2Tunnel, CarrierRawStream, CarrierQUICStream, CarrierQUICDatagram) {
			errs = append(errs, fmt.Errorf("fallbacks[%d]: unsupported carrier %q", i, fb.Carrier))
		}
		if c.Mode == "paranoid" && fb.Carrier != CarrierH2Tunnel {
			errs = append(errs, fmt.Errorf("fallbacks[%d]: paranoid mode requires h2-tunnel", i))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) setDefaults() {
	if s.Listen == "" {
		s.Listen = ":443"
	}
	if s.Limits.HandshakesPerIP == "" {
		s.Limits.HandshakesPerIP = "5/s"
	}
	if s.Limits.MaxStreamsPerUser == 0 {
		s.Limits.MaxStreamsPerUser = 256
	}
	if s.Outbound == "" {
		s.Outbound = "freedom"
	}
	if s.Shaping.Padding == "" {
		s.Shaping.Padding = "adaptive"
	}
	if s.Shaping.Cover == "" {
		s.Shaping.Cover = "lite"
	}
}

// SetDefaults normalizes a programmatically constructed server configuration.
func (s *Server) SetDefaults() { s.setDefaults() }

func (s Server) Validate() error {
	var errs []error
	if !oneOf(s.Outbound, "freedom", "blackhole") {
		errs = append(errs, fmt.Errorf("unsupported outbound %q (supported: freedom, blackhole)", s.Outbound))
	}
	if len(s.OutboundChain) > 0 && s.Outbound != "freedom" {
		errs = append(errs, errors.New("outbound_chain cannot be combined with a non-default outbound"))
	}
	for i, hop := range s.OutboundChain {
		switch hop.Type {
		case "freedom", "blackhole":
			if hop.ClientConfig != "" {
				errs = append(errs, fmt.Errorf("outbound_chain[%d].client_config is only valid for type sw", i))
			}
		case "sw":
			if hop.ClientConfig == "" {
				errs = append(errs, fmt.Errorf("outbound_chain[%d].client_config is required for type sw", i))
			}
		default:
			errs = append(errs, fmt.Errorf("outbound_chain[%d]: unsupported type %q", i, hop.Type))
		}
	}
	if err := validateHostPort(s.Listen); err != nil {
		errs = append(errs, fmt.Errorf("listen: %w", err))
	}
	if len(s.Certs) == 0 {
		errs = append(errs, errors.New("at least one certificate is required"))
	}
	for i, cert := range s.Certs {
		if !validHost(cert.SNI) || cert.Cert == "" || cert.Key == "" {
			errs = append(errs, fmt.Errorf("certs[%d] requires sni, cert and key", i))
		}
	}
	if len(s.Users) == 0 {
		errs = append(errs, errors.New("at least one user is required"))
	}
	seen := make(map[string]struct{}, len(s.Users))
	for i, user := range s.Users {
		if err := validateUUID(user.UUID); err != nil {
			errs = append(errs, fmt.Errorf("users[%d]: %w", i, err))
		}
		key := strings.ToLower(user.UUID)
		if _, ok := seen[key]; ok {
			errs = append(errs, fmt.Errorf("users[%d]: duplicate uuid", i))
		}
		seen[key] = struct{}{}
		if user.Rate != "" {
			if _, err := ParseBitRate(user.Rate); err != nil {
				errs = append(errs, fmt.Errorf("users[%d].rate: %w", i, err))
			}
		}
	}
	if s.DecoyRoot == "" {
		errs = append(errs, errors.New("decoy_root is required"))
	}
	if s.Limits.MaxStreamsPerUser < 1 || s.Limits.MaxStreamsPerUser > 65535 {
		errs = append(errs, errors.New("limits.max_streams_per_user must be between 1 and 65535"))
	}
	if !validRate(s.Limits.HandshakesPerIP) {
		errs = append(errs, errors.New("limits.handshakes_per_ip must look like 5/s"))
	}
	if s.Shaping.Padding != "" && !oneOf(s.Shaping.Padding, "adaptive", "constant", "off") {
		errs = append(errs, fmt.Errorf("unsupported shaping.padding %q", s.Shaping.Padding))
	}
	if s.Shaping.Cover != "" && !oneOf(s.Shaping.Cover, "lite", "aggressive", "off") {
		errs = append(errs, fmt.Errorf("unsupported shaping.cover %q", s.Shaping.Cover))
	}
	if s.Shaping.HeavyProfile != "" && s.Shaping.HeavyProfile != "video" {
		errs = append(errs, fmt.Errorf("unsupported shaping.heavy_profile %q", s.Shaping.HeavyProfile))
	}
	if s.Shaping.SessionRotate != "" || s.Shaping.RateCap != "" {
		errs = append(errs, errors.New("session_rotate and rate_cap are client shaping fields; use users[].rate on the server"))
	}
	return errors.Join(errs...)
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

func validHost(host string) bool {
	return host != "" && !strings.Contains(host, ":") && !strings.ContainsAny(host, " /\\\x00")
}

func validateHostPort(hostport string) error {
	if hostport == "" {
		return errors.New("address is required")
	}
	return validateHostPortSyntax(hostport)
}
