//go:build linux || android

package main

import (
	"fmt"
	"net"
	"syscall"
)

func interfaceDialer(name string) (*net.Dialer, error) {
	if len(name) == 0 || len(name) > 15 {
		return nil, fmt.Errorf("invalid interface name")
	}
	return &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var setErr error
		if err := raw.Control(func(fd uintptr) {
			setErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return setErr
	}}, nil
}
