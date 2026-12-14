// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"dnshived/internal/relayrender"
)

const leaseTimeInputPattern = `[0-9]+[smhdSMHD]?|infinite`

// minLeaseTime is dnsmasq's own floor; a shorter value would not be what clients get.
const minLeaseTime = 2 * time.Minute

var leaseTimeValue = regexp.MustCompile(`^([0-9]{1,9}[smhd]?|infinite)$`)

// leaseTimeFromForm checks a scope's lease time as entered; blank means the default.
func leaseTimeFromForm(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return "", nil
	}
	if !leaseTimeValue.MatchString(v) {
		return "", fmt.Errorf("lease time %q: use 30m, 12h, 7d, a number of seconds, or infinite", v)
	}
	d, err := relayrender.ParseLeaseTime(v)
	if err != nil {
		return "", fmt.Errorf("lease time %q: %w", v, err)
	}
	if v != "infinite" && d < minLeaseTime {
		return "", fmt.Errorf("lease time %q: the shortest is 2m", v)
	}
	return v, nil
}
