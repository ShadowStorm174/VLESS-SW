// Package udprelay maintains per-destination NAT associations for SW UDP streams.
package udprelay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"vless-sw/sw/frame"
	"vless-sw/sw/mux"
)

const DefaultNATTimeout = 5 * time.Minute

type Relay struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	Timeout     time.Duration
}

type association struct {
	address frame.Address
	conn    net.Conn
	close   sync.Once
}

func (a *association) Close() {
	a.close.Do(func() { _ = a.conn.Close() })
}

type natTable struct {
	mu      sync.Mutex
	entries map[string]*association
}

func (t *natTable) remove(key string, target *association) {
	t.mu.Lock()
	if t.entries[key] == target {
		delete(t.entries, key)
	}
	t.mu.Unlock()
	target.Close()
}

func (t *natTable) closeAll() {
	t.mu.Lock()
	entries := make([]*association, 0, len(t.entries))
	for _, entry := range t.entries {
		entries = append(entries, entry)
	}
	t.entries = make(map[string]*association)
	t.mu.Unlock()
	for _, entry := range entries {
		entry.Close()
	}
}

// Handle serves UDP_DATAGRAM frames until the logical stream closes.
func (r *Relay) Handle(stream *mux.Stream) {
	table := &natTable{entries: make(map[string]*association)}
	defer table.closeAll()
	for {
		address, payload, err := stream.ReadDatagram()
		if err != nil {
			return
		}
		key := address.NetworkAddress()
		table.mu.Lock()
		entry := table.entries[key]
		table.mu.Unlock()
		if entry == nil {
			entry, err = r.openAssociation(stream, table, key, address)
			if err != nil {
				continue
			}
		}
		timeout := r.Timeout
		if timeout == 0 {
			timeout = DefaultNATTimeout
		}
		_ = entry.conn.SetDeadline(time.Now().Add(timeout))
		if _, err := entry.conn.Write(payload); err != nil {
			table.remove(key, entry)
		}
	}
}

func (r *Relay) openAssociation(stream *mux.Stream, table *natTable, key string, address frame.Address) (*association, error) {
	dial := r.DialContext
	if dial == nil {
		dialer := &net.Dialer{}
		dial = dialer.DialContext
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	connection, err := dial(ctx, "udp", key)
	cancel()
	if err != nil {
		return nil, err
	}
	entry := &association{address: address, conn: connection}
	table.mu.Lock()
	if existing := table.entries[key]; existing != nil {
		table.mu.Unlock()
		connection.Close()
		return existing, nil
	}
	table.entries[key] = entry
	table.mu.Unlock()
	go r.readRemote(stream, table, key, entry)
	return entry, nil
}

func (r *Relay) readRemote(stream *mux.Stream, table *natTable, key string, entry *association) {
	buffer := make([]byte, 65535)
	for {
		n, err := entry.conn.Read(buffer)
		if err != nil {
			table.remove(key, entry)
			return
		}
		if n == 0 {
			continue
		}
		if err := stream.WriteDatagram(entry.address.Host, entry.address.Port, buffer[:n]); err != nil {
			if !errors.Is(err, io.EOF) {
				table.remove(key, entry)
			}
			return
		}
	}
}
