// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnshived/internal/dnsprobe"
)

func TestNameTestHandlerRefusesBadRequests(t *testing.T) {
	t.Parallel()
	many := strings.Repeat(`{"name":"a","type":"A"},`, nameTestMax) + `{"name":"a","type":"A"}`
	for _, body := range []string{"", "{}", `{"names":[{"name":"","type":"A"}]}`, `{"names":[{"name":"a"}]}`, `{"names":[` + many + `]}`} {
		w := httptest.NewRecorder()
		nameTestHandler(&ProbeConfig{})(w, httptest.NewRequest(http.MethodPost, "/api/v1/name-test", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("body %.40q: status %d", body, w.Code)
		}
	}
}

func TestRunNameTestsKeepsOrderAndBoundsParallel(t *testing.T) {
	old := dnsProbeFn
	t.Cleanup(func() { dnsProbeFn = old })
	var running, peak atomic.Int32
	dnsProbeFn = func(_, name, _ string, _ time.Duration) (dnsprobe.Result, error) {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(time.Millisecond)
		running.Add(-1)
		return dnsprobe.Result{Answered: true, All: []string{name}}, nil
	}
	queries := make([]nameTestQuery, nameTestMax)
	for i := range queries {
		queries[i] = nameTestQuery{Name: strconv.Itoa(i), Type: "A"}
	}
	for i, r := range runNameTests("192.0.2.1", queries) {
		if r.Name != queries[i].Name || len(r.Data) != 1 || r.Data[0] != queries[i].Name {
			t.Fatalf("result %d = %+v", i, r)
		}
	}
	if peak.Load() > nameTestParallel {
		t.Errorf("%d queries at once, want at most %d", peak.Load(), nameTestParallel)
	}
}
