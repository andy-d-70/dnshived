package loglevel

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

func reset(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(new(bytes.Buffer)) })
	mu.Lock()
	escalated = map[string]time.Time{}
	suppressed = map[string]int{}
	lastValue = map[string]string{}
	bursts = map[string]*burst{}
	held = [heldMax]heldLine{}
	captured = nil
	mu.Unlock()
	journal = false
	now = time.Now
	if err := Set("auto"); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestSetValidatesAndReportsCurrent(t *testing.T) {
	reset(t)
	for _, v := range []string{"", "auto", "debug", "info", "warning"} {
		if err := Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	if err := Set("verbose"); err == nil {
		t.Fatal("Set(verbose) accepted an invalid value")
	}
	if err := Set("info"); err != nil {
		t.Fatal(err)
	}
	if got := Current(); got != "info" {
		t.Fatalf("Current() = %q, want info", got)
	}
	if err := Set(""); err != nil {
		t.Fatal(err)
	}
	if got := Current(); got != "auto" {
		t.Fatalf("Current() after \"\" = %q, want auto", got)
	}
}

func TestExplicitLevelsFilter(t *testing.T) {
	buf := reset(t)
	cases := []struct {
		level               string
		wantD, wantI, wantW bool
	}{
		{"debug", true, true, true},
		{"info", false, true, true},
		{"warning", false, false, true},
	}
	for _, c := range cases {
		buf.Reset()
		if err := Set(c.level); err != nil {
			t.Fatal(err)
		}
		Debugf("[AGENT:D] d")
		Infof("[AGENT:I] i")
		Warnf("[AGENT:W] w")
		out := buf.String()
		if strings.Contains(out, "[AGENT:D]") != c.wantD || strings.Contains(out, "[AGENT:I]") != c.wantI || strings.Contains(out, "[AGENT:W]") != c.wantW {
			t.Errorf("level %s logged %q", c.level, out)
		}
	}
}

func TestAutoSuppressesDebugAndCountsIt(t *testing.T) {
	buf := reset(t)
	Infof("[AGENT:STATE] gate open")
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed")
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed")
	if strings.Contains(buf.String(), "TOKEN_ACQ") {
		t.Fatalf("auto logged debug detail: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "[AGENT:STATE] gate open") {
		t.Fatalf("auto dropped info: %q", buf.String())
	}
	buf.Reset()
	flushSummary()
	if !strings.Contains(buf.String(), "[LOG:SUMMARY]") || !strings.Contains(buf.String(), "AGENT:TOKEN_ACQ x2") {
		t.Fatalf("summary = %q", buf.String())
	}
	buf.Reset()
	flushSummary()
	if buf.Len() != 0 {
		t.Fatalf("empty window still summarised: %q", buf.String())
	}
}

func TestWarningEscalatesSubsystemForFiveMinutes(t *testing.T) {
	buf := reset(t)
	t0 := time.Now()
	now = func() time.Time { return t0 }
	Warnf("[AGENT:ERROR] something failed")
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed")
	if !strings.Contains(buf.String(), "[AGENT:TOKEN_ACQ] witness confirmed") {
		t.Fatalf("debug not escalated after warning: %q", buf.String())
	}
	Debugf("[DESIRED:STICKY] other subsystem")
	if strings.Contains(buf.String(), "DESIRED:STICKY") {
		t.Fatalf("escalation leaked to another subsystem: %q", buf.String())
	}
	now = func() time.Time { return t0.Add(escalateFor + time.Second) }
	buf.Reset()
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed")
	if buf.Len() != 0 {
		t.Fatalf("escalation did not expire: %q", buf.String())
	}
}

func TestInfoOnChangeLogsOnlyChanges(t *testing.T) {
	buf := reset(t)
	InfoOnChange("token:office", "2/3", "[AGENT:TOKEN_ACQ] agreed %s", "2/3")
	InfoOnChange("token:office", "2/3", "[AGENT:TOKEN_ACQ] agreed %s", "2/3")
	InfoOnChange("token:office", "3/3", "[AGENT:TOKEN_ACQ] agreed %s", "3/3")
	if n := strings.Count(buf.String(), "[AGENT:TOKEN_ACQ]"); n != 2 {
		t.Fatalf("logged %d lines, want 2 (first and changed): %q", n, buf.String())
	}
}

func TestDebugModeLogsEverythingUnsummarised(t *testing.T) {
	buf := reset(t)
	if err := Set("debug"); err != nil {
		t.Fatal(err)
	}
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed")
	flushSummary()
	if !strings.Contains(buf.String(), "TOKEN_ACQ") || strings.Contains(buf.String(), "SUMMARY") {
		t.Fatalf("debug mode output = %q", buf.String())
	}
}

func TestStepfLevelFollowsOutcome(t *testing.T) {
	buf := reset(t)
	if err := Set("warning"); err != nil {
		t.Fatal(err)
	}
	Stepf(true, "[DECOMMISSION] ok step")
	if buf.Len() != 0 {
		t.Fatalf("successful step logged at warning: %q", buf.String())
	}
	Stepf(false, "[DECOMMISSION] failed step")
	if !strings.Contains(buf.String(), "failed step") {
		t.Fatalf("failed step not logged at warning: %q", buf.String())
	}
}

func TestOnChangeRepeatsStayQuietWhileEscalated(t *testing.T) {
	buf := reset(t)
	WarnOnChange("witness:office", "standalone", "[AGENT:STANDALONE] witness confirmed for %s", "office")
	for i := 0; i < 5; i++ {
		WarnOnChange("witness:office", "standalone", "[AGENT:STANDALONE] witness confirmed for %s", "office")
		InfoOnChange("lone:office", "allowed", "[AGENT:STANDALONE_ALLOWED] scope %s", "office")
	}
	if n := strings.Count(buf.String(), "[AGENT:STANDALONE]"); n != 1 {
		t.Fatalf("standalone warning logged %d times, want 1: %q", n, buf.String())
	}
	if n := strings.Count(buf.String(), "[AGENT:STANDALONE_ALLOWED]"); n != 1 {
		t.Fatalf("allowed line logged %d times while AGENT is escalated, want 1: %q", n, buf.String())
	}
	WarnOnChange("witness:office", "deny 1/3 need 2", "[AGENT:TOKEN_DENY] quorum not reached for %s", "office")
	if !strings.Contains(buf.String(), "TOKEN_DENY") {
		t.Fatalf("changed outcome not logged: %q", buf.String())
	}
}

func TestOnChangeRepeatsLoggedInDebugMode(t *testing.T) {
	buf := reset(t)
	if err := Set("debug"); err != nil {
		t.Fatal(err)
	}
	WarnOnChange("witness:x", "a", "[AGENT:STANDALONE] a")
	WarnOnChange("witness:x", "a", "[AGENT:STANDALONE] a")
	if n := strings.Count(buf.String(), "[AGENT:STANDALONE]"); n != 2 {
		t.Fatalf("debug mode logged %d lines, want 2", n)
	}
}

func TestAutoSumsUpScopesAndShowsHeldLinesOnWarning(t *testing.T) {
	buf := reset(t)
	t0 := time.Now()
	now = func() time.Time { return t0 }
	for _, s := range []string{"a-1", "a-2", "a-3"} {
		Infof("[AGENT:START] scope %s", s)
	}
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed for scope %s", "a-3")
	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("wrote %d lines, want the first only: %q", n, buf.String())
	}
	now = func() time.Time { return t0.Add(burstFor + time.Second) }
	flushBursts()
	if !strings.Contains(buf.String(), "[AGENT:START] 2 more like this: a-2, a-3") {
		t.Fatalf("no summary of the burst: %q", buf.String())
	}
	buf.Reset()
	Warnf("[AGENT:ERROR] scope %s: gate failed", "a-3")
	out := buf.String()
	if !strings.Contains(out, "[HELD ") || !strings.Contains(out, "scope a-3") || strings.Contains(out, "a-2") {
		t.Fatalf("held lines of a-3 expected: %q", out)
	}
	buf.Reset()
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed for scope %s", "a-3")
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed for scope %s", "a-2")
	if out := buf.String(); !strings.Contains(out, "a-3") || strings.Contains(out, "a-2") {
		t.Fatalf("detail only for the failing scope expected: %q", out)
	}
}

func TestAutoSumsUpTheSameWarningForManyScopes(t *testing.T) {
	buf := reset(t)
	t0 := time.Now()
	now = func() time.Time { return t0 }
	for _, s := range []string{"a-1", "a-2", "a-3"} {
		Debugf("[AGENT:PLANE] scope %s built", s)
	}
	for _, s := range []string{"a-1", "a-2", "a-3"} {
		Warnf("[AGENT:SCOPEBEACON] core-2 unreachable on scope %s", s)
	}
	out := buf.String()
	if n := strings.Count(out, "\n"); n != 2 || !strings.Contains(out, "scope a-1 built") {
		t.Fatalf("want the first warning and its held line only: %q", out)
	}
	buf.Reset()
	Debugf("[AGENT:TOKEN_ACQ] witness confirmed for scope %s", "a-2")
	if buf.Len() != 0 {
		t.Fatalf("a summed warning opened its scope: %q", buf.String())
	}
	Warnf("[AGENT:GATE] scope %s: gate closed", "a-2")
	if out := buf.String(); !strings.Contains(out, "[HELD ") || !strings.Contains(out, "unreachable on scope a-2") {
		t.Fatalf("another warning must bring out what was held: %q", out)
	}
	buf.Reset()
	now = func() time.Time { return t0.Add(warnBurstFor + time.Second) }
	flushBursts()
	if !strings.Contains(buf.String(), "[AGENT:SCOPEBEACON] 2 more like this: a-2, a-3") {
		t.Fatalf("no summary of the warnings: %q", buf.String())
	}
}

func TestCapturedLinesFollowTheLevel(t *testing.T) {
	buf := reset(t)
	w := Writer(buf)
	if err := Set("warning"); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{
		"2026/12/22 16:00:00 [RELAY] started\n",
		"2026/12/22 16:00:00 [RELOAD] applied: 2 added, 0 failed []\n",
		"2026/12/22 16:00:00 [RELAY] [WATCH] WARNING scope big-1: no answer\n",
		"2026/12/22 16:00:00 [AUTH] admin logged in\n",
	} {
		if _, err := w.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if out := buf.String(); strings.Contains(out, "started") || strings.Contains(out, "applied") || !strings.Contains(out, "WARNING") || !strings.Contains(out, "logged in") {
		t.Fatalf("warning level wrote %q", out)
	}
}
