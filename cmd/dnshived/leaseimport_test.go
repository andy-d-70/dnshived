// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/leasesvc"
)

func importCluster() *config.Cluster {
	return &config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {
		VIP: "10.0.10.1/24", NodeIP: "10.0.10.2/24", Gateway: "10.0.10.254",
		DHCPRange: [2]string{"10.0.10.100", "10.0.10.200"}, DHCPLeaseTime: "2h",
	}}}
}

func TestLeaseRuntime_ImportPass(t *testing.T) {
	l := newTestLeaseRuntime(t)
	path := filepath.Join(t.TempDir(), "leases-central")
	now := time.Now()
	line := fmt.Sprintf("%d 00:00:00:00:00:0a 10.0.10.100 laptop *\n0 00:00:00:00:00:0b 10.0.10.101 * 01:00:00:00:00:00:0b\n", now.Add(time.Hour).Unix())
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	l.importPass(importCluster(), path, now)
	if n := l.store.View().CountOf(dhcpserver.RowLease); n != 2 {
		t.Fatalf("both dnsmasq leases are in the cluster store, got %d", n)
	}
	st := l.importStatus()
	if st == nil || st["stats"].(leasesvc.ImportStats).New != 2 || st["error"] != "" {
		t.Fatalf("status %+v", st)
	}
	rev := l.store.View().Rev()
	l.importPass(importCluster(), path, now.Add(leaseImportEvery))
	if l.store.View().Rev() != rev {
		t.Fatal("an unchanged lease file is not read again before the forced pass")
	}
	l.importPass(importCluster(), path, now.Add(leaseImportForced+time.Second))
	if l.store.View().Rev() != rev {
		t.Fatal("a forced pass over the same leases writes nothing")
	}
	l.importPass(importCluster(), filepath.Join(t.TempDir(), "missing"), now)
}

func TestImportScopes(t *testing.T) {
	s := importScopes(importCluster())
	if len(s) != 1 || s[0].Subnet.String() != "10.0.10.0/24" || s[0].Lease != 2*time.Hour {
		t.Fatalf("%+v", s)
	}
}
