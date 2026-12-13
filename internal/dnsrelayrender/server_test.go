// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrelayrender

import "testing"

func TestValidServer(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"192.0.2.1": true, "192.0.2.1#5353": true, "192.0.2.1:53": true, "2001:db8::1": true, "[2001:db8::1]:53": true,
		"192.0.2.1@198.51.100.7": true, "/corp.example/192.0.2.2": true, "/a.test/b.test/192.0.2.2#54": true,
		"/lan/": true, "/lan/#": true, "//192.0.2.3": true,
		"": false, "resolver.example": false, "192.0.2.1#0": false, "/lan": false, "/*x.test/192.0.2.1": false,
	} {
		if got := ValidServer(in); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}
