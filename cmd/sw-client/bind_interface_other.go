//go:build !linux && !android

package main

import (
	"errors"
	"net"
)

func interfaceDialer(_ string) (*net.Dialer, error) {
	return nil, errors.New("network interface binding requires Linux or Android")
}
