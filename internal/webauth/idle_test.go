// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package webauth

import (
	"testing"
	"time"
)

func TestIdleTimeoutTravelsWithTheUserStore(t *testing.T) {
	remote := &Store{}
	if got := remote.IdleTimeout(); got != DefaultIdleMinutes*time.Minute {
		t.Errorf("unset: %s", got)
	}
	unset := remote.Meta().Hash
	if err := remote.Mutate("core-1", func(d *Store) error { d.IdleMinutes = 10; return nil }); err != nil {
		t.Fatal(err)
	}
	if remote.Meta().Hash == unset {
		t.Error("a set value does not change the content hash")
	}
	items, err := remote.Items()
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := remote.WithItems(items)
	if err != nil {
		t.Fatal(err)
	}
	local := &Store{}
	if adopted, _ := local.Adopt(rebuilt, "core-2"); !adopted {
		t.Fatal("the newer document was not adopted")
	}
	if got := local.IdleTimeout(); got != 10*time.Minute {
		t.Errorf("after adopting: %s", got)
	}
	local.IdleMinutes = 100000
	if got := local.IdleTimeout(); got != DefaultIdleMinutes*time.Minute {
		t.Errorf("out of range: %s", got)
	}
}
