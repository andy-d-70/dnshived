// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"slices"
	"testing"
)

func TestParseServer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, in, addr, source string
		domains                []string
		bad                    bool
	}{
		{name: "plain", in: "192.0.2.1", addr: "192.0.2.1:53"},
		{name: "dnsmasq port", in: "192.0.2.1#5353", addr: "192.0.2.1:5353"},
		{name: "colon port", in: "192.0.2.1:53", addr: "192.0.2.1:53"},
		{name: "ipv6", in: "2001:db8::1", addr: "[2001:db8::1]:53"},
		{name: "ipv6 port", in: "2001:db8::1#853", addr: "[2001:db8::1]:853"},
		{name: "bracketed", in: "[2001:db8::1]:53", addr: "[2001:db8::1]:53"},
		{name: "source address", in: "192.0.2.1@198.51.100.7", addr: "192.0.2.1:53", source: "198.51.100.7"},
		{name: "source interface", in: "192.0.2.1@ens18", addr: "192.0.2.1:53", source: "ens18"},
		{name: "one domain", in: "/Corp.Example./192.0.2.2", addr: "192.0.2.2:53", domains: []string{"corp.example"}},
		{name: "two domains", in: "/a.test/b.test/192.0.2.2#54", addr: "192.0.2.2:54", domains: []string{"a.test", "b.test"}},
		{name: "local only", in: "/lan/", domains: []string{"lan"}},
		{name: "other servers", in: "/lan/#", domains: []string{"lan"}},
		{name: "names without a dot", in: "//192.0.2.3", addr: "192.0.2.3:53", domains: []string{""}},
		{name: "empty", in: " ", bad: true},
		{name: "name instead of address", in: "resolver.example", bad: true},
		{name: "bad port", in: "192.0.2.1#70000", bad: true},
		{name: "open domain", in: "/lan", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseServer(tc.in)
			if tc.bad {
				if err == nil {
					t.Fatalf("%q accepted: %+v", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			addr := ""
			if got.addr != nil {
				addr = got.addr.String()
			}
			if addr != tc.addr || got.source != tc.source || !slices.Equal(got.domains, tc.domains) {
				t.Fatalf("%q: addr %q source %q domains %q", tc.in, addr, got.source, got.domains)
			}
		})
	}
}

func TestRouteFor(t *testing.T) {
	t.Parallel()
	def, corp, deep, short := &upstreamPool{}, &upstreamPool{}, &upstreamPool{}, &upstreamPool{}
	r := &routes{defaults: []*upstreamPool{def}, domains: map[string][]*upstreamPool{
		"corp.example": {corp}, "a.corp.example": {deep}, "lan": nil, "": {short},
	}}
	for _, tc := range []struct {
		name, qname string
		want        *upstreamPool
		local       bool
	}{
		{name: "default", qname: "www.example.org", want: def},
		{name: "domain itself", qname: "corp.example", want: corp},
		{name: "below", qname: "x.corp.example", want: corp},
		{name: "longest wins", qname: "x.a.corp.example", want: deep},
		{name: "label boundary", qname: "notcorp.example", want: def},
		{name: "local only", qname: "printer.lan", local: true},
		{name: "single label", qname: "printer", want: short},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pools := r.match(tc.qname)
			if tc.local || tc.want == nil {
				if len(pools) != 0 {
					t.Fatalf("%s forwarded", tc.qname)
				}
				return
			}
			if len(pools) != 1 || pools[0] != tc.want {
				t.Fatalf("%s: wrong servers", tc.qname)
			}
		})
	}
}

func TestCacheIsEmptiedWhenTheServersChange(t *testing.T) {
	oldList, oldEvery, oldRoutes, oldPools := appliedUpstreams.Load(), everyPool.Load(), activeRoutes.Load(), upstreamPools.Load()
	t.Cleanup(func() {
		appliedUpstreams.Store(oldList)
		everyPool.Store(oldEvery)
		activeRoutes.Store(oldRoutes)
		upstreamPools.Store(oldPools)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	everyPool.Store(&[]*upstreamPool{})
	appliedUpstreams.Store(nil)
	apply := func(server string) {
		if err := applyUpstreams(ctx, &Config{Upstreams: []string{server}, UpstreamSocketPoolSize: 1}); err != nil {
			t.Fatal(err)
		}
	}
	apply("127.0.0.1#5301")
	shard := cacheShards[0]
	entries := func() int {
		shard.mu.Lock()
		defer shard.mu.Unlock()
		return len(shard.items)
	}
	cacheFlushAll()
	shard.mu.Lock()
	shard.items[cacheKey{}] = &cacheEntry{}
	shard.mu.Unlock()
	apply("127.0.0.1#5301")
	if entries() != 1 {
		t.Fatal("unchanged servers must keep the cache")
	}
	apply("127.0.0.1#5302")
	if entries() != 0 {
		t.Fatal("the cache still holds answers of the old server")
	}
}
