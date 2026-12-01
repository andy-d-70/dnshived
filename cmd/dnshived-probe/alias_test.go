// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "testing"

func TestLocalParent_InterfaceMap(t *testing.T) {
	c := &ProbeConfig{InterfaceMap: map[string]string{"trunk1": "ens19", "mgmt": "ens18"}}
	for in, want := range map[string]string{"trunk1": "ens19", "mgmt": "ens18", "ens20": "ens20", "": ""} {
		if got := c.localParent(in); got != want {
			t.Errorf("localParent(%q) = %q, want %q", in, got, want)
		}
	}
	if (&ProbeConfig{}).localParent("ens19") != "ens19" {
		t.Error("without a map the name must stay")
	}
}
