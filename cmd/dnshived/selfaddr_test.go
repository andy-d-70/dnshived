// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestOwnAddressingFix(t *testing.T) {
	mk := func(role, addr string, sfx map[string]string) *config.Cluster {
		c := &config.Cluster{Role: role, ControlAddr: addr}
		if sfx != nil {
			c.ScopeDefaults = &config.ScopeDefaults{NodeIPSuffixes: sfx}
		}
		return c
	}
	for _, tt := range []struct {
		name  string
		c     *config.Cluster
		peers map[string]string
		want  string // "" = no change
	}{
		{"no node suffixes in use", mk("core-3", "192.0.2.26:9443", nil), nil, ""},
		{"own entry missing", mk("core-3", "192.0.2.26:9443", map[string]string{"core-1": "52", "core-2": "51"}), nil, "26"},
		{"own entry empty", mk("core-3", "192.0.2.26:9443", map[string]string{"core-1": "52", "core-3": ""}), nil, "26"},
		{"own entry collides with another role", mk("core-2", "192.0.2.51:9443", map[string]string{"core-1": "55", "core-2": "55"}), nil, "51"},
		{"already right", mk("core-1", "192.0.2.52:9443", map[string]string{"core-1": "52"}), nil, ""},
		{"differs on purpose: left alone", mk("core-1", "192.0.2.52:9443", map[string]string{"core-1": "11", "core-2": "12"}), nil, ""},
		{"no IPv4 control address", mk("core-1", "[2001:db8::1]:9443", map[string]string{"core-2": "12"}), nil, ""},
		{"not a core", mk("probe", "192.0.2.54:9443", map[string]string{"core-1": "52"}), nil, ""},
		{"leftover of a replaced core", mk("core-1", "192.0.2.52:9443", map[string]string{"core-1": "55", "core-2": "51", "core-3": "26"}), map[string]string{"core-2": "192.0.2.51:9443", "core-3": "192.0.2.26:9443"}, "52"},
		{"others follow no convention: left alone", mk("core-1", "192.0.2.52:9443", map[string]string{"core-1": "55", "core-2": "11", "core-3": "26"}), map[string]string{"core-2": "192.0.2.51:9443", "core-3": "192.0.2.26:9443"}, ""},
		{"no other address known: left alone", mk("core-1", "192.0.2.52:9443", map[string]string{"core-1": "55", "core-2": "51"}), map[string]string{}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := map[string]string{}
			if tt.c.ScopeDefaults != nil {
				for k, v := range tt.c.ScopeDefaults.NodeIPSuffixes {
					before[k] = v
				}
			}
			next, _ := ownAddressingFix(tt.c, tt.peers)
			if tt.want == "" {
				if next != nil {
					t.Fatalf("changed: %v", next.ScopeDefaults.NodeIPSuffixes)
				}
				return
			}
			if next == nil || next.ScopeDefaults.NodeIPSuffixes[tt.c.Role] != tt.want {
				t.Fatalf("want %s, got %+v", tt.want, next)
			}
			for k, v := range before {
				if k != tt.c.Role && next.ScopeDefaults.NodeIPSuffixes[k] != v {
					t.Errorf("another role's entry %s changed", k)
				}
				if tt.c.ScopeDefaults.NodeIPSuffixes[k] != v {
					t.Errorf("the input map was modified at %s", k)
				}
			}
		})
	}
}
