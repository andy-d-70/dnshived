// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"context"
	"testing"
	"time"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

// A backup restored onto an empty cluster writes leases before their scope is committed.
func TestServer_LeaseRowsOfAScopeAddedLater(t *testing.T) {
	srv, _, store := newTestServer(t, faultfs.New(1))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		store.Close()
	}()

	mac := [6]byte{0xaa, 0xbb, 0xcc, 0, 0, 0x99}
	ip := [4]byte{10, 0, 20, 105}
	l := Lease{Scope: "lab", IP: ip, ClientKey: string(append([]byte{1}, mac[:]...)), HWAddr: mac[:], State: StateActive,
		Start: t0.UnixMilli(), Expiry: t0.Add(time.Hour).UnixMilli(), LeaseSecs: 3600}
	row := RemoteRow{ID: LeaseRowID(l.Scope, l.IP), Rev: 5, Body: l.Encode()}
	if _, err := srv.Exchange(ctx, ExchangeIn{Rows: []RemoteRow{row}, Head: 5}); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t)
	cfg.Scopes = append(cfg.Scopes, labScope(t))
	if err := srv.Reconfigure(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	offer := func(client [6]byte) [4]byte {
		t.Helper()
		got := make(chan []byte, 1)
		if !srv.Submit(encodeReq(t, req(Discover, client, nil)), "lab", func(b []byte, _ Dest) { got <- b }) {
			t.Fatal("request not queued")
		}
		select {
		case b := <-got:
			p, err := Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			return p.YIAddr
		case <-time.After(5 * time.Second):
			t.Fatal("no offer")
			return [4]byte{}
		}
	}
	if got := offer(mac); got != ip {
		t.Fatalf("the restored client is offered %v, want %v", got, ip)
	}
	if got := offer([6]byte{2, 0, 0, 0, 0, 1}); got == ip {
		t.Fatal("the restored address is offered to another client")
	}
}
