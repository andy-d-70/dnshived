// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"dnshived/internal/config"
)

// lockedLog: the journal driver logs from its own goroutine while the test reads and resets.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *lockedLog) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}

func TestStageLog(t *testing.T) {
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	base, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	good, bad := *base, *base
	good.LogLevel = "debug"
	bad.GlobalDNSRecords = []config.DNSRecord{{Name: "host.example.lan", Type: "A", Value: "not-an-address"}}
	secret := *base
	secret.APITokens = []config.APIToken{{Name: "ops", Token: "never-in-a-log-0123456789abcdef", Role: "admin"}}

	var out lockedLog
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	h := j.handlePendingStage(func() string { return j.dataDir })

	tests := []struct {
		name string
		req  stageRequest
		ok   bool
		want []string
	}{
		{"nothing sent", stageRequest{Author: "ann"}, true, []string{"nothing to stage", `by "ann"`}},
		{"staged", stageRequest{Author: "ann", Changes: itemChanges(t, *base, good)}, true, []string{"Pending updated (", "1 change(s) sent", `by "ann"`, "log_level"}},
		{"refused", stageRequest{Author: "bob", Changes: itemChanges(t, *base, bad)}, false, []string{"refused (", `by "bob"`, "global_dns_records"}},
		{"own fields", stageRequest{Author: "ann", Own: &secret}, true, []string{"this core's own fields staged"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out.Reset()
			code, _ := post(t, h, tt.req)
			if (code == http.StatusOK) != tt.ok {
				t.Fatalf("status %d", code)
			}
			got := out.String()
			if n := strings.Count(got, "[PENDING:STAGE]"); n != 1 {
				t.Fatalf("%d lines, want 1:\n%s", n, got)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			if strings.Contains(got, "never-in-a-log") {
				t.Errorf("a secret was logged:\n%s", got)
			}
		})
	}
}
