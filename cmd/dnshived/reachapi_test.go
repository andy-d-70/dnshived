// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestSetReachTargets_RefusesBadInputAndRunsOnlyWithTheJournal(t *testing.T) {
	prev := cfgJournal.Load()
	cfgJournal.Store(nil)
	t.Cleanup(func() { cfgJournal.Store(prev) })
	for _, tt := range []struct {
		body string
		code int
	}{
		{`{}`, http.StatusBadRequest},
		{`{"actor":"ann","targets":["192.0.2.1","192.0.2.2"]}`, http.StatusBadRequest},
		{`{"actor":"ann","targets":["not-an-ip"]}`, http.StatusBadRequest},
		{`{"actor":"ann","targets":["192.0.2.1"],"x":1}`, http.StatusBadRequest},
		{`{"actor":"ann","targets":["192.0.2.1"]}`, http.StatusConflict},
	} {
		rec := httptest.NewRecorder()
		handleSetReachTargets("/nonexistent")(rec, httptest.NewRequest(http.MethodPost, "/api/v1/reach-targets", strings.NewReader(tt.body)))
		if rec.Code != tt.code {
			t.Errorf("%s: %d, want %d (%s)", tt.body, rec.Code, tt.code, rec.Body)
		}
	}
}

func TestSetReachTargets_SavesThroughTheJournal(t *testing.T) {
	path := writeBaseConfig(t)
	singleCoreJournal(t, path)
	rec := httptest.NewRecorder()
	handleSetReachTargets(path)(rec, httptest.NewRequest(http.MethodPost, "/api/v1/reach-targets", strings.NewReader(`{"actor":"ann","targets":["192.0.2.1","198.51.100.1","203.0.113.1"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	c, err := config.Load(path)
	if err != nil || len(c.ReachTargets) != 3 {
		t.Fatalf("saved: %v %v", c.ReachTargets, err)
	}
	if _, rev, _, err := cfgJournal.Load().doc.Load(); err != nil || rev == 0 {
		t.Fatalf("the change went through the journal: rev %d %v", rev, err)
	}
}
