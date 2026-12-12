// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"testing"
)

func TestHostAddrsByIndex_FindsLoopbackAndIsCached(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface")
	}
	byIx, err := hostAddrsByIndex()
	if err != nil {
		t.Fatalf("hostAddrsByIndex: %v", err)
	}
	found := false
	for _, ip := range byIx[lo.Index] {
		found = found || ip.Equal(net.ParseIP("127.0.0.1"))
	}
	if !found {
		t.Fatalf("127.0.0.1 not listed under lo (index %d): %v", lo.Index, byIx[lo.Index])
	}
	if !isLocalAddr("127.0.0.1:9443") || isLocalAddr("192.0.2.77:9443") {
		t.Error("isLocalAddr must recognise loopback and nothing foreign")
	}

	old := readHostAddrs
	t.Cleanup(func() { readHostAddrs = old })
	calls := 0
	readHostAddrs = func() (map[int][]net.IP, error) { calls++; return nil, nil }
	hostAddrsByIndex()
	if calls != 0 {
		t.Errorf("a second call within %v read the kernel again", hostAddrsTTL)
	}
}
