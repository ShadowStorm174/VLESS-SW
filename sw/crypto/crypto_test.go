package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

const testUUID = "3b24f3d0-0e5a-4d1c-b36b-3ea2f2f849d4"

func TestStaticSecretVector(t *testing.T) {
	secret, err := SecretFromUUID(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(secret[:]); got != "884b8c2fc74d4302c3ed2b947795b3c37fd51aea192b57a9a80db316260b13a4" {
		t.Fatalf("unexpected static secret: %s", got)
	}
	index := ClientIndex(secret)
	if got := hex.EncodeToString(index[:]); got != "26b8d2059d5941b4" {
		t.Fatalf("unexpected client index: %s", got)
	}
}

func TestRecordRoundTripAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeySize)
	iv := bytes.Repeat([]byte{0x24}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	for i := 0; i < 3; i++ {
		plaintext := bytes.Repeat([]byte{byte(i + 1)}, 1000+i)
		record, err := sender.Seal(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := receiver.Open(record)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(opened, plaintext) {
			t.Fatal("plaintext changed")
		}
	}
	record, _ := sender.Seal([]byte("authentic"))
	record[len(record)-1] ^= 1
	if _, err := receiver.Open(record); err == nil {
		t.Fatal("tampered record was accepted")
	}
}

func TestRecordRejectsNonceReplay(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	iv := bytes.Repeat([]byte{9}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	record, _ := sender.Seal([]byte("first"))
	if _, err := receiver.Open(record); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Open(record); err == nil {
		t.Fatal("replayed nonce was accepted")
	}
}

func TestRecordCountRatchet(t *testing.T) {
	key := bytes.Repeat([]byte{1}, KeySize)
	iv := bytes.Repeat([]byte{2}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	sender.maxRecords, receiver.maxRecords = 2, 2
	originalKey := sender.key
	for i := 0; i < 5; i++ {
		record, err := sender.Seal([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := receiver.Open(record)
		if err != nil || len(plaintext) != 1 || plaintext[0] != byte(i) {
			t.Fatalf("record %d failed after ratchet: %v", i, err)
		}
	}
	if sender.key == originalKey {
		t.Fatal("key did not ratchet")
	}
	if sender.key != receiver.key || sender.counter != receiver.counter {
		t.Fatal("ratchet state diverged")
	}
}

func TestRecordTimeRatchet(t *testing.T) {
	key := bytes.Repeat([]byte{3}, KeySize)
	iv := bytes.Repeat([]byte{4}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	now := time.Unix(1700000000, 0)
	sender.now = func() time.Time { return now }
	receiver.now = func() time.Time { return now }
	sender.lastRatchet, receiver.lastRatchet = now, now
	originalKey := sender.key
	for i := 0; i < 3; i++ {
		if i == 1 {
			now = now.Add(RatchetInterval + time.Second)
		}
		record, _ := sender.Seal([]byte{byte(i)})
		if _, err := receiver.Open(record); err != nil {
			t.Fatal(err)
		}
	}
	if sender.key == originalKey || sender.key != receiver.key {
		t.Fatal("time ratchet did not synchronise keys")
	}
}

func TestRecordTimeRatchetToleratesClockSkew(t *testing.T) {
	key := bytes.Repeat([]byte{0x31}, KeySize)
	iv := bytes.Repeat([]byte{0x32}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	senderNow := time.Unix(1700000000, 0)
	receiverNow := senderNow.Add(-2 * time.Minute)
	sender.now = func() time.Time { return senderNow }
	receiver.now = func() time.Time { return receiverNow }
	sender.lastRatchet, receiver.lastRatchet = senderNow, receiverNow
	first, err := sender.Seal([]byte("before-ratchet"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Open(first); err != nil {
		t.Fatal(err)
	}
	senderNow = senderNow.Add(RatchetInterval + time.Second)
	rotated, err := sender.Seal([]byte("after-ratchet"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := receiver.Open(rotated)
	if err != nil || string(plaintext) != "after-ratchet" {
		t.Fatalf("receiver failed to follow authenticated epoch after clock skew: plaintext=%q err=%v", plaintext, err)
	}
	if sender.key != receiver.key || sender.counter != receiver.counter {
		t.Fatal("sender and receiver ratchet state diverged")
	}
}

func TestDatagramOutOfOrderAndReplayWindow(t *testing.T) {
	key := bytes.Repeat([]byte{0x51}, KeySize)
	iv := bytes.Repeat([]byte{0x52}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	records := make([][]byte, 3)
	for i := range records {
		var err error
		records[i], err = sender.SealDatagram([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, index := range []int{2, 0, 1} {
		plaintext, err := receiver.OpenDatagram(records[index])
		if err != nil || len(plaintext) != 1 || plaintext[0] != byte(index) {
			t.Fatalf("out-of-order datagram %d: %v", index, err)
		}
	}
	if _, err := receiver.OpenDatagram(records[1]); !errors.Is(err, ErrDatagramReplay) {
		t.Fatalf("duplicate datagram error = %v", err)
	}
	for i := 3; i < 70; i++ {
		record, _ := sender.SealDatagram([]byte{byte(i)})
		if _, err := receiver.OpenDatagram(record); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := receiver.OpenDatagram(records[0]); !errors.Is(err, ErrDatagramTooOld) {
		t.Fatalf("old datagram error = %v", err)
	}
}

func TestDatagramRatchetFollowsEpochAndKeepsPreviousReplayWindow(t *testing.T) {
	key := bytes.Repeat([]byte{0x61}, KeySize)
	iv := bytes.Repeat([]byte{0x62}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	senderNow := time.Unix(1700000000, 0)
	receiverNow := senderNow.Add(-2 * time.Minute)
	sender.now = func() time.Time { return senderNow }
	receiver.now = func() time.Time { return receiverNow }
	sender.datagramLastRatchet, receiver.datagramLastRatchet = senderNow, receiverNow
	old := make([][]byte, 3)
	for i := range old {
		var err error
		old[i], err = sender.SealDatagram([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := receiver.OpenDatagram(old[1]); err != nil || got[0] != 1 {
		t.Fatalf("out-of-order old epoch record: %x %v", got, err)
	}
	senderNow = senderNow.Add(RatchetInterval + time.Second)
	newEpoch, err := sender.SealDatagram([]byte("new epoch"))
	if err != nil {
		t.Fatal(err)
	}
	spoof := append([]byte(nil), newEpoch...)
	spoof[len(spoof)-1] ^= 0x80
	if _, err := receiver.OpenDatagram(spoof); err == nil || receiver.datagramEpoch != 0 {
		t.Fatal("unauthenticated future epoch changed receiver state")
	}
	if got, err := receiver.OpenDatagram(newEpoch); err != nil || string(got) != "new epoch" {
		t.Fatalf("new epoch record: %q %v", got, err)
	}
	if got, err := receiver.OpenDatagram(old[0]); err != nil || got[0] != 0 {
		t.Fatalf("reordered previous epoch record: %x %v", got, err)
	}
	if _, err := receiver.OpenDatagram(old[1]); !errors.Is(err, ErrDatagramReplay) {
		t.Fatalf("old epoch replay error = %v", err)
	}
	if sender.datagramEpoch != receiver.datagramEpoch || sender.datagramKey != receiver.datagramKey {
		t.Fatal("datagram ratchet epochs diverged")
	}
}

func TestDatagramCountRatchet(t *testing.T) {
	key := bytes.Repeat([]byte{0x71}, KeySize)
	iv := bytes.Repeat([]byte{0x72}, IVSize)
	sender, _ := NewRecordCipher(key, iv)
	receiver, _ := NewRecordCipher(key, iv)
	sender.maxRecords, receiver.maxRecords = 2, 2
	for i := 0; i < 5; i++ {
		record, err := sender.SealDatagram([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		plain, err := receiver.OpenDatagram(record)
		if err != nil || len(plain) != 1 || plain[0] != byte(i) {
			t.Fatalf("datagram %d after count ratchet: %x %v", i, plain, err)
		}
	}
	if sender.datagramEpoch != 2 || receiver.datagramEpoch != 2 || sender.datagramKey != receiver.datagramKey {
		t.Fatal("count ratchet state diverged")
	}
}

func TestDatagramKeysAreDomainSeparated(t *testing.T) {
	base := TrafficKeys{
		ClientToServer: DirectionKey{Key: [KeySize]byte{1}},
		ServerToClient: DirectionKey{Key: [KeySize]byte{2}},
	}
	send, receive := DeriveDatagramKeys(base, true)
	if send.Key == base.ClientToServer.Key || receive.Key == base.ServerToClient.Key || send.Key == receive.Key {
		t.Fatal("DATAGRAM keys were not domain-separated")
	}
	serverSend, serverReceive := DeriveDatagramKeys(base, false)
	if serverSend != receive || serverReceive != send {
		t.Fatal("client/server DATAGRAM directions differ")
	}
}
