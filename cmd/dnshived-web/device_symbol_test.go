// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
)

func TestDeviceSymbol(t *testing.T) {
	for vendor, kind := range map[string]string{
		"Audinate Pty L":    "audio device",
		"Seiko Epson Corp.": "printer",
		"Cisco Systems":     "network device",
		"Somebody Else":     "unknown kind of device",
		"":                  "unknown kind of device",
	} {
		if got := string(deviceSymbol(vendor)); !strings.Contains(got, "<title>"+kind+"</title>") {
			t.Errorf("%q: %s", vendor, got)
		}
	}
}
