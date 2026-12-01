package dispatch

import (
	"context"
	"errors"
	"net"
	"testing"
)

type outboundFunc func(context.Context, string, string) (net.Conn, error)

func (f outboundFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestChainOutboundFallsBackInOrder(t *testing.T) {
	var attempted []string
	left, right := net.Pipe()
	defer right.Close()
	chain := ChainOutbound{
		outboundFunc(func(context.Context, string, string) (net.Conn, error) {
			attempted = append(attempted, "first")
			return nil, errors.New("unavailable")
		}),
		outboundFunc(func(context.Context, string, string) (net.Conn, error) {
			attempted = append(attempted, "second")
			return left, nil
		}),
	}
	conn, err := chain.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if len(attempted) != 2 || attempted[0] != "first" || attempted[1] != "second" {
		t.Fatalf("unexpected order: %v", attempted)
	}
}

func TestChainOutboundReturnsJoinedErrorWhenAllFail(t *testing.T) {
	chain := ChainOutbound{
		outboundFunc(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("one") }),
		outboundFunc(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("two") }),
	}
	if _, err := chain.DialContext(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("expected chain failure")
	}
}
