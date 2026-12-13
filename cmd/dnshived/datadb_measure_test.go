// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datarows"
	"dnshived/internal/dnsrepl"
)

// TestMeasureDataImport times moving a large configuration into the database on three in-process cores. It runs only
// when asked: DNSHIVED_MEASURE=scopes,reservations-per-scope,records go test -run MeasureDataImport -v ./cmd/dnshived
func TestMeasureDataImport(t *testing.T) {
	var scopes, reservations, records int
	if n, _ := fmt.Sscanf(os.Getenv("DNSHIVED_MEASURE"), "%d,%d,%d", &scopes, &reservations, &records); n != 3 {
		t.Skip("DNSHIVED_MEASURE is not set")
	}
	cores := threeCores(t)
	var leader *testCore
	for _, c := range cores {
		cfg, err := config.Load(c.j.path)
		if err != nil {
			t.Fatal(err)
		}
		fillMeasured(cfg, scopes, reservations, records)
		if err := config.Save(c.j.path, cfg); err != nil {
			t.Fatal(err)
		}
		c.j.client.Timeout = 10 * time.Minute
		c.j.liveConfig = func() *config.Cluster {
			cfg, err := config.Load(c.j.path)
			if err != nil {
				t.Error(err)
				return nil
			}
			cfg.Peers = []string{"peer-a", "peer-b"}
			return cfg
		}
		if c.j.node.Role() == dnsrepl.Leader {
			leader = c
		}
	}
	start := time.Now()
	cfg, err := config.Load(leader.j.path)
	if err != nil {
		t.Fatal(err)
	}
	load := time.Since(start)
	runtime.GC()
	start = time.Now()
	err = leader.j.migrate("measure")
	took := time.Since(start)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	rows := leader.j.store.View().CountOf(datarows.TypeItem)
	s, _ := datadb.Read(leader.j.store.View())
	t.Logf("scopes=%d reservations=%d records=%d rows=%d: import %v (reading the files once %v), heap from system %d MiB for 3 cores, state %s",
		len(cfg.Scopes), scopes*reservations, records, rows, took.Round(time.Millisecond), load.Round(time.Millisecond), mem.HeapSys>>20, s.State)
	if err != nil {
		t.Fatal(err)
	}
}

func fillMeasured(c *config.Cluster, scopes, reservations, records int) {
	c.Scopes = map[string]config.ScopeConfig{}
	for i := range scopes {
		net := fmt.Sprintf("10.%d.%d.", 1+i/250, i%250)
		sc := config.ScopeConfig{Parent: "ens19", VLANID: 10 + i, VRRPID: 1 + i%200, VIP: net + "1/24", NodeIP: net + "11/24", DHCPRange: [2]string{net + "100", net + "250"}, Gateway: net + "254", PreferredWorker: config.RoleCore1}
		for r := range reservations {
			sc.Reservations = append(sc.Reservations, config.Reservation{MAC: fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", i>>8, i&255, r>>8, r&255), IP: fmt.Sprintf("%s%d", net, 20+r), Hostname: fmt.Sprintf("res-%d-%d", i, r)})
		}
		c.Scopes[fmt.Sprintf("s%04d", i)] = sc
	}
	c.LocalDomains = nil
	for d := 0; d*500 < records; d++ {
		ld := config.LocalDomain{Name: fmt.Sprintf("d%04d.lan", d)}
		for h := 0; h < 500 && d*500+h < records; h++ {
			ld.Records = append(ld.Records, config.LocalDomainHost{Host: fmt.Sprintf("h%04d", h), Type: "A", Value: fmt.Sprintf("172.%d.%d.%d", 16+d/250, d%250, h%250)})
		}
		c.LocalDomains = append(c.LocalDomains, ld)
	}
}
