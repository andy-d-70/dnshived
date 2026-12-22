package main

import (
	"testing"

	"dnshived/internal/agent"
)

func TestConfirmedDriftNeedsTwoReadings(t *testing.T) {
	a, b := agent.PlaneHealth{Scope: "a"}, agent.PlaneHealth{Scope: "b"}
	got := confirmedDrift(map[string]agent.PlaneHealth{"a": a, "b": b}, map[string]agent.PlaneHealth{"a": a})
	if _, ok := got["a"]; !ok || len(got) != 1 {
		t.Fatalf("got %v, want only a", got)
	}
}
