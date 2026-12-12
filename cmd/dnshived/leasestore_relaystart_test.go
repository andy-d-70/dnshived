// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestRelayStarting(t *testing.T) {
	_, missing := net.Dial("unix", filepath.Join(t.TempDir(), "absent.sock"))
	if !relayStarting(missing) {
		t.Errorf("a missing socket is the relay starting: %v", missing)
	}
	if relayStarting(errors.New("relay answered garbage")) {
		t.Error("another error is not")
	}
}
