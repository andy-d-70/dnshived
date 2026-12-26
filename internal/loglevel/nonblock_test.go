// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package loglevel

import (
	"strings"
	"sync"
	"testing"
	"time"
)

type gatedWriter struct {
	gate chan struct{}
	mu   sync.Mutex
	got  strings.Builder
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	<-g.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.got.Write(p)
}

func (g *gatedWriter) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.got.String()
}

func TestNonBlocking_AReaderThatStopsDoesNotStopTheWriter(t *testing.T) {
	g := &gatedWriter{gate: make(chan struct{})}
	w := NonBlocking(g)
	start := time.Now()
	for range logQueue + 100 {
		if _, err := w.Write([]byte("line\n")); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took > 20*logWriteWait {
		t.Fatalf("writes blocked for %s", took)
	}
	close(g.gate)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(g.String(), "[LOG:DROPPED]") {
		if time.Now().After(deadline) {
			t.Fatal("dropped lines were not reported")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNonBlocking_ALineIsWrittenBeforeWriteReturns(t *testing.T) {
	g := &gatedWriter{gate: make(chan struct{})}
	close(g.gate)
	if _, err := NonBlocking(g).Write([]byte("last words\n")); err != nil {
		t.Fatal(err)
	}
	if got := g.String(); got != "last words\n" {
		t.Fatalf("written %q", got)
	}
}
