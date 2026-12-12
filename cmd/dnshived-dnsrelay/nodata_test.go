// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "testing"

func TestAsNoData(t *testing.T) {
	msg := func(rcode, answers byte) []byte {
		return []byte{0, 1, 0x81, 0x80 | rcode, 0, 1, 0, answers, 0, 1, 0, 0}
	}
	for _, c := range []struct{ rcode, answers, want byte }{{3, 0, 0}, {3, 1, 3}, {0, 0, 0}, {2, 0, 2}, {5, 0, 5}} {
		m := msg(c.rcode, c.answers)
		asNoData(m)
		if m[3]&0x0f != c.want || m[3]&0xf0 != 0x80 {
			t.Errorf("rcode %d answers %d: %x", c.rcode, c.answers, m[3])
		}
	}
	asNoData([]byte{1, 2, 3})
}
