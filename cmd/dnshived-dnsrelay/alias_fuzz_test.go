// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnsrelay/dnsanswer"
)

// Whatever a resolver sends for an alias's target, adding it must not fault or produce an unreadable message.
func FuzzAddTarget(f *testing.F) {
	local := []byte{0, 7, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, 'b', 0}
	f.Add([]byte{0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'b', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1})
	f.Add([]byte{0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'b', 0, 0, 15, 0, 1, 0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 4, 0, 1, 0xc0, 12})
	f.Fuzz(func(t *testing.T, target []byte) {
		if len(target) > 4096 {
			return
		}
		out, ok := addTarget(local, target)
		if !ok {
			return
		}
		off, fine := questionEndOffset(out)
		for range int(out[7]) + int(out[6])<<8 + int(out[9]) + int(out[8])<<8 {
			if !fine {
				break
			}
			_, _, _, _, _, off, fine = parseRR(out, off)
		}
		if !fine || off != len(out) {
			t.Fatalf("unreadable: %x from %x", out, target)
		}
		dnsanswer.AliasTarget(out)
	})
}

func FuzzAliasTarget(f *testing.F) {
	f.Add([]byte{0, 7, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, 'b', 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) >= 12 {
			dnsanswer.AliasTarget(msg)
		}
	})
}
