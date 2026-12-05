// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsservice

import "testing"

func TestCutoverRefusal(t *testing.T) {
	r := newRig(t)
	r.svc.o.CutoverRefusal = "not in this version"
	if code, _ := r.do("POST", "/api/v1/dnsstore/settings", `{"authoritative":true}`); code != 422 || r.svc.Authoritative() {
		t.Fatalf("code = %d, authoritative = %v", code, r.svc.Authoritative())
	}
	if code, _ := r.do("POST", "/api/v1/dnsstore/settings", `{"authoritative":false}`); code != 200 {
		t.Errorf("switching off must stay possible: %d", code)
	}
}
