package integration_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	"vless-sw/config"
	swcrypto "vless-sw/sw/crypto"
	"vless-sw/sw/frame"
)

func TestMaxStreamsPerUserAcrossTunnels(t *testing.T) {
	environment := newEnvironment(t)
	environment.server.Config.Limits.MaxStreamsPerUser = 1
	first := environment.connect(t, config.CarrierRawStream)
	defer first.Close()
	host, portText, _ := net.SplitHostPort(environment.echo)
	port, _ := strconv.Atoi(portText)
	address := frame.Address{Command: frame.CommandTCP, Host: host, Port: uint16(port)}
	if _, err := first.Open(address); err != nil {
		t.Fatal(err)
	}
	secret, _ := swcrypto.SecretFromUUID(testUUID)
	index := swcrypto.ClientIndex(secret)
	deadline := time.Now().Add(5 * time.Second)
	for environment.server.StreamQuota.Active(index) != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if environment.server.StreamQuota.Active(index) != 1 {
		t.Fatal("first tunnel did not acquire the user quota")
	}
	second := environment.connect(t, config.CarrierRawStream)
	defer second.Close()
	if _, err := second.Open(address); err == nil {
		select {
		case <-second.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("second tunnel exceeded the shared per-user stream limit")
		}
	}
	if active := environment.server.StreamQuota.Active(index); active != 1 {
		t.Fatalf("active streams = %d, want only the first tunnel's stream", active)
	}
}
