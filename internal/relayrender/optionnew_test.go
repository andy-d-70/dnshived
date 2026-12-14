// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import "testing"

func TestCheckNewDHCPOption_AddressPairs(t *testing.T) {
	for line, ok := range map[string]bool{
		"option:static-route,192.0.2.0,192.0.2.1": true, "option:static-route,192.0.2.0": false,
		"21,192.0.2.0,192.0.2.1,192.0.2.2": false, "option:static-route": true, "option:router,192.0.2.1": true,
	} {
		if err := CheckNewDHCPOption(line, "lan"); (err == nil) != ok {
			t.Errorf("%q: %v", line, err)
		}
	}
	if err := CheckDHCPOption("option:static-route,192.0.2.0", "lan"); err != nil {
		t.Errorf("a stored line must still be sent: %v", err)
	}
}
