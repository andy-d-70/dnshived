// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"sync"
	"time"

	"dnshived/internal/netsnap"
)

// hostAddrsTTL bounds how long the host's address list is reused; the management VIP is the only address that moves.
const hostAddrsTTL = 5 * time.Second

var hostAddrCache struct {
	mu   sync.Mutex
	at   time.Time
	byIx map[int][]net.IP
	err  error
}

// hostAddrsByIndex returns every address of the host grouped by interface index, from one netlink dump (asking each
// interface for its addresses dumps all of them every time).
func hostAddrsByIndex() (map[int][]net.IP, error) {
	hostAddrCache.mu.Lock()
	defer hostAddrCache.mu.Unlock()
	if hostAddrCache.byIx != nil && time.Since(hostAddrCache.at) < hostAddrsTTL {
		return hostAddrCache.byIx, hostAddrCache.err
	}
	byIx, err := readHostAddrs()
	hostAddrCache.byIx, hostAddrCache.err, hostAddrCache.at = byIx, err, time.Now()
	return byIx, err
}

var readHostAddrs = func() (map[int][]net.IP, error) {
	byIx, err := netsnap.TakeAddrs()
	if err != nil {
		return nil, err
	}
	out := make(map[int][]net.IP, len(byIx))
	for ix, addrs := range byIx {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out[ix] = append(out[ix], n.IP)
			}
		}
	}
	return out, nil
}
