package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

func validateHostPortSyntax(hostport string) error {
	_, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}

func validateUUID(value string) error {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return fmt.Errorf("invalid UUID %q", value)
	}
	compact := strings.ReplaceAll(value, "-", "")
	if _, err := hex.DecodeString(compact); err != nil {
		return fmt.Errorf("invalid UUID %q", value)
	}
	return nil
}

// ParseHandshakeRate converts the configured N/s handshake allowance.
func ParseHandshakeRate(value string) (int, error) {
	number, unit, ok := strings.Cut(strings.TrimSpace(value), "/")
	if !ok || unit != "s" || number == "" {
		return 0, fmt.Errorf("rate must look like 5/s")
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("rate must look like 5/s")
	}
	return n, nil
}

// ParseBitRate parses decimal bps, kbps, mbps and gbps values.
func ParseBitRate(value string) (int64, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	multiplier := float64(1)
	for _, unit := range []struct {
		suffix     string
		multiplier float64
	}{{"gbps", 1e9}, {"mbps", 1e6}, {"kbps", 1e3}, {"bps", 1}} {
		if strings.HasSuffix(normalized, unit.suffix) {
			normalized = strings.TrimSpace(strings.TrimSuffix(normalized, unit.suffix))
			multiplier = unit.multiplier
			break
		}
	}
	if normalized == "" {
		return 0, fmt.Errorf("bit rate is empty")
	}
	number, err := strconv.ParseFloat(normalized, 64)
	if err != nil || number <= 0 || number > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("invalid bit rate %q", value)
	}
	return int64(number * multiplier), nil
}

// ParseDurationRange parses either a fixed duration or an inclusive min-max range.
func ParseDurationRange(value string) (time.Duration, time.Duration, error) {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, fmt.Errorf("duration range must look like 2-10m")
	}
	if len(parts) == 1 {
		minimum, err := time.ParseDuration(parts[0])
		if err != nil || minimum <= 0 {
			return 0, 0, fmt.Errorf("duration range must look like 2-10m")
		}
		return minimum, minimum, nil
	}
	maximum, err := time.ParseDuration(parts[1])
	if err != nil || maximum <= 0 {
		return 0, 0, fmt.Errorf("duration range must look like 2-10m")
	}
	minimum, minErr := time.ParseDuration(parts[0])
	if minErr != nil {
		// Permit the documented shorthand 2-10m, inheriting the maximum's unit.
		for _, unit := range []string{"ms", "us", "µs", "ns", "s", "m", "h"} {
			if strings.HasSuffix(parts[1], unit) {
				minimum, minErr = time.ParseDuration(parts[0] + unit)
				break
			}
		}
	}
	if minErr != nil || minimum <= 0 || maximum < minimum {
		return 0, 0, fmt.Errorf("duration range must have positive min <= max")
	}
	return minimum, maximum, nil
}

func validRate(value string) bool {
	_, err := ParseHandshakeRate(value)
	return err == nil
}
