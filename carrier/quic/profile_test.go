package quic

import (
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

func TestChromeConfigTransportProfile(t *testing.T) {
	cfg := ChromeConfig()
	if len(cfg.Versions) != 1 || cfg.Versions[0] != quicgo.Version1 {
		t.Fatalf("versions = %v, want QUIC v1", cfg.Versions)
	}
	if !cfg.EnableDatagrams {
		t.Fatal("DATAGRAM support is disabled")
	}
	if cfg.InitialStreamReceiveWindow != 6<<20 || cfg.MaxStreamReceiveWindow != 6<<20 {
		t.Fatalf("stream windows = %d/%d, want 6 MiB", cfg.InitialStreamReceiveWindow, cfg.MaxStreamReceiveWindow)
	}
	if cfg.InitialConnectionReceiveWindow != 15<<20 || cfg.MaxConnectionReceiveWindow != 15<<20 {
		t.Fatalf("connection windows = %d/%d, want 15 MiB", cfg.InitialConnectionReceiveWindow, cfg.MaxConnectionReceiveWindow)
	}
	if cfg.InitialPacketSize != 1350 || !cfg.DisablePathMTUDiscovery {
		t.Fatalf("packet profile = %d, PMTUD disabled = %v", cfg.InitialPacketSize, cfg.DisablePathMTUDiscovery)
	}
	if cfg.MaxIdleTimeout != 60*time.Second || cfg.KeepAlivePeriod != 15*time.Second {
		t.Fatalf("timeouts = %v/%v", cfg.MaxIdleTimeout, cfg.KeepAlivePeriod)
	}
}

func TestChromeConfigReturnsIndependentValues(t *testing.T) {
	first := ChromeConfig()
	second := ChromeConfig()
	first.Versions[0] = quicgo.Version2
	first.InitialPacketSize = 1200
	if second.Versions[0] != quicgo.Version1 || second.InitialPacketSize != 1350 {
		t.Fatal("ChromeConfig callers share mutable profile state")
	}
}
