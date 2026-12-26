// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"testing"
	"time"

	"dnshived/internal/dhcpprobe"
)

func TestDHCPHeard(t *testing.T) {
	allowedScopesMu.Lock()
	old := allowedScopes
	allowedScopes = map[string]bool{"a": true, "b": true}
	allowedScopesMu.Unlock()
	defer func() {
		allowedScopesMu.Lock()
		allowedScopes = old
		allowedScopesMu.Unlock()
		heardProbeFn = dhcpprobe.ProbeRaw
	}()
	heardProbeFn = func(iface string, _ time.Duration, o dhcpprobe.Options) (dhcpprobe.Result, error) {
		if !o.NoPromisc {
			t.Error("probe must not switch the interface to promiscuous mode")
		}
		server := "192.0.2.254"
		if iface == "eth0.3" {
			server = "192.0.2.1" // a server that is not the cluster's
		}
		return dhcpprobe.Result{Offers: []dhcpprobe.Offer{{ServerID: net.ParseIP(server)}}}, nil
	}
	items := []InterfaceItem{
		{Scope: "a", Parent: "eth0", VLANID: 2, VIP: "192.0.2.254/24"},
		{Scope: "b", Parent: "eth0", VLANID: 3, VIP: "192.0.2.254/24"},
		{Scope: "c", Parent: "eth0", VLANID: 4, VIP: "192.0.2.254/24"},
	}
	got, err := dhcpHeard(Request{MAC: "02:00:00:00:00:01", Items: items})
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "heard" || got[1] != "" || got[2] == "" || got[2] == "heard" {
		t.Fatalf("results = %q", got)
	}
	if _, err := dhcpHeard(Request{MAC: "00:00:00:00:00:01", Items: items}); err == nil {
		t.Fatal("a globally administered MAC must be refused")
	}
}
