package mux

import "testing"

func TestStreamQuotaAcrossUsers(t *testing.T) {
	quota := NewStreamQuota()
	var first, second [8]byte
	first[0], second[0] = 1, 2
	if !quota.Acquire(first, 1) || quota.Acquire(first, 1) {
		t.Fatal("per-user limit was not enforced")
	}
	if !quota.Acquire(second, 1) {
		t.Fatal("first user consumed another user's quota")
	}
	quota.Release(first)
	if quota.Active(first) != 0 || !quota.Acquire(first, 1) {
		t.Fatal("released quota was not reusable")
	}
	quota.Release(first)
	quota.Release(first) // Extra releases must not make the counter negative.
	if quota.Active(first) != 0 {
		t.Fatal("negative quota state")
	}
}
