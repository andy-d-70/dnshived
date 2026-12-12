package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyAdoptSwitches(t *testing.T) {
	dir := t.TempDir()
	allowed := []string{filepath.Join(dir, "config-journal.enable"), filepath.Join(dir, "lease-store.enable")}
	outside := filepath.Join(filepath.Dir(dir), "evil.enable")

	applyAdoptSwitches([]string{"lease-store.enable", "lab-profile.enable", "../evil.enable", ""}, allowed)

	if _, err := os.Stat(allowed[1]); err != nil {
		t.Errorf("allowed switch sent by the cluster was not created: %v", err)
	}
	if _, err := os.Stat(allowed[0]); err == nil {
		t.Error("a switch the cluster did not send was created")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("a name outside the allowlist was created")
	}
	if _, err := os.Stat(filepath.Join(dir, "lab-profile.enable")); err == nil {
		t.Error("lab-profile.enable is never taken over")
	}
}

func TestBootstrapAdoptRequest_SwitchesRoundTrip(t *testing.T) {
	raw, err := json.Marshal(bootstrapAdoptRequest{ClusterJSON: json.RawMessage(`{}`), Switches: []string{"dns-store.enable"}})
	if err != nil {
		t.Fatal(err)
	}
	var got bootstrapAdoptRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Switches) != 1 || got.Switches[0] != "dns-store.enable" {
		t.Errorf("switches = %v after a round trip", got.Switches)
	}
	var old struct {
		ClusterJSON json.RawMessage `json:"cluster_json"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Errorf("an older receiver cannot read the request: %v", err)
	}
}

func TestWriteAdoptJournalStamp(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cluster.json")
	good := json.RawMessage(`{"rev":159,"sha256":"` + strings.Repeat("a", 64) + `"}`)
	writeAdoptJournalStamp(cfgPath, good)
	if got, err := os.ReadFile(cfgPath + ".journal"); err != nil || string(got) != string(good) {
		t.Fatalf("stamp not kept: %q %v", got, err)
	}
	other := filepath.Join(t.TempDir(), "cluster.json")
	for _, bad := range []string{`{"rev":0,"sha256":"x"}`, `not json`, `{"rev":5}`} {
		writeAdoptJournalStamp(other, json.RawMessage(bad))
		if _, err := os.Stat(other + ".journal"); err == nil {
			t.Errorf("an unusable stamp %s was written", bad)
		}
	}
}
