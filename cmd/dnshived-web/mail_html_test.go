// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"dnshived/internal/notify"
)

func TestMailLevel(t *testing.T) {
	for class, want := range map[string]string{
		notify.ClassError: notify.LevelAlarm, notify.ClassWarning: notify.LevelWarn, notify.ClassSummary: notify.LevelOK, notify.ClassNotify: notify.LevelOK,
	} {
		if got := mailLevel(notify.Message{Class: class}); got != want {
			t.Errorf("%s: %s, want %s", class, got, want)
		}
	}
	if got := mailLevel(notify.Message{Class: notify.ClassSummary, Level: notify.LevelAlarm}); got != notify.LevelAlarm {
		t.Errorf("a summary with problems must take its own level, got %s", got)
	}
}

func TestRenderMailHTML_ColourMatchesTheMessage(t *testing.T) {
	at := time.Date(2026, 11, 21, 6, 0, 40, 0, time.UTC)
	for kind, stripe := range map[string]string{"warning": "#f2c200", "error": "#d32f2f", "summary": "#2e9d4f", "notify": "#2e9d4f"} {
		m, _ := sampleMessage(kind, "lab", "https://x", "t", at, time.UTC)
		if out := renderMailHTML(m, time.UTC); !strings.Contains(out, "border-left:6px solid "+stripe) {
			t.Errorf("%s mail: stripe %s missing", kind, stripe)
		}
	}
	bad := notify.BuildSummary(notify.Facts{Cluster: "lab", From: at.Add(-time.Hour), To: at, LeasesTotal: -1,
		Nodes: []notify.NodeLine{{Name: "core-1", Reachable: true}, {Name: "core-2"}}}, time.UTC)
	if out := renderMailHTML(bad, time.UTC); !strings.Contains(out, "border-left:6px solid #d32f2f") {
		t.Error("a summary that reports a lost core must be red")
	}
}

func TestRenderMailHTML_HeadlineLinkSeparatorThenDetails(t *testing.T) {
	at := time.Date(2026, 11, 21, 6, 0, 40, 0, time.UTC)
	m := notify.Alert(notify.Warning, "lab", []notify.Event{{Time: at, Level: "WARNING", Prefix: "AGENT:WARN", Message: "disk full", Node: "core<b>3</b>"}}, time.UTC, "https://dns.example.org:8443")
	out := renderMailHTML(m, time.UTC)
	for _, want := range []string{"cid:" + mailLogoCID, ">dnshived<", "Warning</div>", "lab", "2026-11-21 06:00:40 UTC", "#7a5c00", "Open dnshived", "https://dns.example.org:8443", "core&lt;b&gt;3&lt;/b&gt;", "[lab] Warning: "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "<b>3</b>") {
		t.Error("event text must be escaped")
	}
	if strings.Index(out, "Open dnshived") > strings.Index(out, ">What<") {
		t.Error("the link belongs above the technical details")
	}
	if p := os.Getenv("MAIL_PREVIEW_DIR"); p != "" {
		for _, k := range []string{"summary", "notify", "warning", "error"} {
			sm, _ := sampleMessage(k, "lab", "https://dns.example.org:8443", "tester", at, time.UTC)
			_ = os.WriteFile(p+"/"+k+".html", []byte(renderMailHTML(sm, time.UTC)), 0o644)
		}
	}
}

func TestSampleMessage_EveryClassHasItsSubject(t *testing.T) {
	at := time.Date(2026, 11, 21, 6, 0, 40, 0, time.UTC)
	for kind, class := range map[string]string{"notify": "Notify", "": "Notify", "summary": "Summary", "warning": "Warning", "error": "Error"} {
		m, ok := sampleMessage(kind, "lab", "", "x", at, time.UTC)
		if !ok || !strings.HasPrefix(m.Subject(), "[lab] "+class+": ") {
			t.Errorf("%q: %v %q", kind, ok, m.Subject())
		}
	}
	for _, kind := range []string{"", "notify", "warning", "error", "summary"} {
		m, _ := sampleMessage(kind, "lab", "", "x", at, time.UTC)
		if !strings.HasPrefix(m.Title, "Test") || strings.Contains(m.Subject(), "backup") {
			t.Errorf("%q: subject %q does not say it is a test", kind, m.Subject())
		}
		if kind != "summary" && !strings.Contains(strings.ToLower(m.Details[0].Rows[0].Value), "test") {
			t.Errorf("%q: first line %q does not say it is a test", kind, m.Details[0].Rows[0].Value)
		}
	}
	if _, ok := sampleMessage("bogus", "lab", "", "x", at, time.UTC); ok {
		t.Error("unknown kind accepted")
	}
	m, _ := sampleMessage("summary", "lab", "", "x", at, time.UTC)
	if len(m.Details) != 0 || len(m.Facts) == 0 {
		t.Error("a summary carries facts, no technical details")
	}
}
