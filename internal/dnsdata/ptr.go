// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import "strings"

// maxPTRNames bounds the generated reverse records of one address; a blocklist points thousands of names at one.
const maxPTRNames = 64

// PTRCount counts the reverse records generated per reverse name.
type PTRCount map[string]int

// Room reports whether rev may get one more name; the unspecified addresses get only one.
func (c PTRCount) Room(rev string) bool {
	if n := c[rev]; n == 0 {
		return true
	} else if n >= maxPTRNames {
		return false
	}
	return rev != "0.0.0.0.in-addr.arpa" && !strings.HasPrefix(rev, "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.")
}

// Add counts one more name of rev.
func (c PTRCount) Add(rev string) { c[rev]++ }
