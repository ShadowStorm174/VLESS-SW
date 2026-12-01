package quic

import (
	"time"

	quicgo "github.com/quic-go/quic-go"
)

const (
	chromeStreamReceiveWindow     = 6 << 20
	chromeConnectionReceiveWindow = 15 << 20
	chromeInitialPacketSize       = 1350
)

// ChromeConfig returns the Chrome-like QUIC transport baseline used by SW.
// It shapes QUIC transport parameters only: quic-go still owns the TLS
// ClientHello, so this is not a byte-for-byte Chrome QUIC fingerprint parrot.
func ChromeConfig() *quicgo.Config {
	return &quicgo.Config{
		Versions:                       []quicgo.Version{quicgo.Version1},
		EnableDatagrams:                true,
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialStreamReceiveWindow:     chromeStreamReceiveWindow,
		MaxStreamReceiveWindow:         chromeStreamReceiveWindow,
		InitialConnectionReceiveWindow: chromeConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     chromeConnectionReceiveWindow,
		InitialPacketSize:              chromeInitialPacketSize,
		DisablePathMTUDiscovery:        true,
	}
}
