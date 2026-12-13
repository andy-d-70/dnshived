// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"testing"
)

func FuzzConvertDnsmasqOption(f *testing.F) {
	for _, s := range []string{"option:ntp-server,10.0.0.1", `224,"a,b"`, "option:domain-search,a.b", "224,01:02"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := parseDnsmasqOption(s, optEnv{scope: "s"})
		if err == nil && !got.skip && (got.code == 0 || got.code == 255) {
			t.Fatalf("%q accepted as %+v", s, got)
		}
	})
}
