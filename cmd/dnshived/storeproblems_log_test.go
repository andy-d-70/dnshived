package main

import (
	"testing"
	"time"
)

func TestProblemLog_KeepsOnlyWhatIsStillWrong(t *testing.T) {
	var l problemLog
	now := time.Unix(1000, 0)
	l.note(now, map[string][]string{"DNS store": {"keeps electing a new leader"}})
	l.note(now.Add(time.Minute), map[string][]string{"DNS store": {"keeps electing a new leader"}})
	if at := l.since["DNS store: keeps electing a new leader"]; !at.Equal(now) {
		t.Fatalf("start of the problem moved to %v", at)
	}
	l.note(now.Add(2*time.Minute), nil)
	if len(l.since) != 0 {
		t.Fatalf("still listed: %v", l.since)
	}
}
