// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"
	"time"

	"dnshived/internal/config"
)

// An instance that did not answer is retried by one caller. A batch round with nothing to renew there must not take
// that turn, or the instance is never asked again.
func TestStartRenewBatchLeavesTheRetryToTheAsker(t *testing.T) {
	a := New(config.RoleCore3, "core-3", 1, "psk", t.TempDir(), nil, nil)
	a.selfAddr = "192.0.2.3:9443"
	a.silent.failed(a.selfAddr, time.Now().Add(-2*silentFor))

	a.startRenewBatch([]string{"office"})

	if a.silent.skip(a.selfAddr, time.Now()) {
		t.Fatal("the round took the retry although it sent nothing")
	}
}
