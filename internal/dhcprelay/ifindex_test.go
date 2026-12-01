// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"net"
	"testing"
)

func TestCurrentIfIndex_MatchesTheKernelAndRefusesBadNames(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface")
	}
	if got := currentIfIndex("lo"); got != lo.Index {
		t.Errorf("currentIfIndex(lo) = %d, want %d", got, lo.Index)
	}
	for _, name := range []string{"", ".", "..", "../lo", "a/b", "definitely-missing-xyz"} {
		if got := currentIfIndex(name); got != 0 {
			t.Errorf("currentIfIndex(%q) = %d, want 0", name, got)
		}
	}
}
