// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"testing"
)

func TestBootstrapDisplayAddress(t *testing.T) {
	for _, tt := range []struct {
		listen string
		local  []string
		want   []string
	}{
		{":443", []string{"192.0.2.5"}, []string{"192.0.2.5"}},
		{":443", []string{"192.0.2.5", "198.51.100.5"}, []string{"192.0.2.5", "198.51.100.5"}},
		{":443", nil, []string{"<this node's address>"}},
		{"0.0.0.0:443", []string{"192.0.2.5"}, []string{"192.0.2.5"}},
		{"192.0.2.9:443", []string{"192.0.2.5"}, []string{"192.0.2.9"}},
	} {
		if got := displayHosts(tt.listen, tt.local); !slices.Equal(got, tt.want) {
			t.Errorf("displayHosts(%q, %v) = %v, want %v", tt.listen, tt.local, got, tt.want)
		}
	}
	for _, tt := range []struct{ listen, host, want string }{
		{":443", "192.0.2.5", "192.0.2.5"},
		{":80", "192.0.2.5", "192.0.2.5"},
		{":8443", "192.0.2.5", "192.0.2.5:8443"},
	} {
		if got := withHost(tt.listen, tt.host); got != tt.want {
			t.Errorf("withHost(%q, %q) = %q, want %q", tt.listen, tt.host, got, tt.want)
		}
	}
}
