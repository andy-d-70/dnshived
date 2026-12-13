// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"sync/atomic"

	"dnsrelay/dnsanswer"
)

// heldAbove holds the names that exist only because the table file has a name below them. Like dnsmasq, "no such
// name" from a resolver becomes "no data" for them (RFC 8020); the table itself keeps such names only inside zones.
var heldAbove atomic.Pointer[map[string]struct{}]

func namesAbove(spec *dnsanswer.Spec) *map[string]struct{} {
	out := map[string]struct{}{}
	for _, rr := range spec.RRs {
		for name := rr.Owner; ; {
			_, parent, ok := strings.Cut(name, ".")
			if _, seen := out[parent]; !ok || seen {
				break
			}
			out[parent] = struct{}{}
			name = parent
		}
	}
	return &out
}

func isHeldAbove(qname string) bool {
	m := heldAbove.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[strings.TrimSuffix(qname, ".")]
	return ok
}
