// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestUpstreamAndVLANSnapshots(t *testing.T) {
	old := everyPool.Load()
	t.Cleanup(func() { everyPool.Store(old) })
	p := &upstreamPool{addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}}
	p.count(2*time.Millisecond, nil)
	p.count(4*time.Millisecond, nil)
	p.count(time.Second, errors.New("timeout"))
	everyPool.Store(&[]*upstreamPool{p})
	got := upstreamSnapshot()
	if len(got) != 1 || got[0] != (upstreamStat{Server: "192.0.2.1:53", Queries: 3, Failures: 1, AvgMS: 3}) {
		t.Fatalf("%+v", got)
	}
	countersFor("stats-a").queries.Add(2)
	countersFor("stats-quiet")
	v := vlanSnapshot()
	if v["stats-a"].Queries != 2 {
		t.Fatalf("%+v", v)
	}
	if _, ok := v["stats-quiet"]; ok {
		t.Fatal("an interface without traffic is left out")
	}
}
