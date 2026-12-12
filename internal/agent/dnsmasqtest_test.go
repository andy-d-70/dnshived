// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestWriteTestedConfig_KeepsTheRunningFileWhenRefused(t *testing.T) {
	old := testDnsmasqConfig
	defer func() { testDnsmasqConfig = old }()
	runs := 0
	testDnsmasqConfig = func(path string) (string, error) {
		runs++
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		switch {
		case strings.Contains(string(b), "bad"):
			return "dnsmasq: duplicate CNAME", nil
		case strings.Contains(string(b), "untestable"):
			return "", errors.New("no dnsmasq")
		}
		return "", nil
	}
	a := &Agent{}
	path := filepath.Join(t.TempDir(), "dns.conf")
	write := func(text, wantWhy, wantFile string) {
		t.Helper()
		why, err := a.writeTestedConfig("central DNS", path, text)
		if err != nil || (why == "") != (wantWhy == "") || !strings.Contains(why, wantWhy) {
			t.Fatalf("%q: why %q err %v", text, why, err)
		}
		b, err := os.ReadFile(path)
		if err != nil || string(b) != wantFile {
			t.Fatalf("%q: file %q err %v, want %q", text, b, err, wantFile)
		}
		if _, err := os.Stat(path + ".new"); err == nil {
			t.Fatalf("%q: the candidate file was left behind", text)
		}
	}
	write("good", "", "good")
	write("bad", "duplicate CNAME", "good")
	write("bad", "duplicate CNAME", "good")
	if runs != 2 {
		t.Errorf("%d test runs: a refused text must not be tested again on every pass", runs)
	}
	if got := a.RefusedConfigs(); len(got) != 1 || !strings.Contains(got[0], "central DNS") {
		t.Errorf("refused = %v", got)
	}
	write("untestable", "", "untestable")
	if got := a.RefusedConfigs(); len(got) != 0 {
		t.Errorf("refused after a good write = %v", got)
	}
}

// The real dnsmasq refuses what the unit tests assume it does.
func TestRealDnsmasqRefusesDuplicateCNAME(t *testing.T) {
	if _, err := exec.LookPath(dnsmasqBinary); err != nil {
		t.Skip("no dnsmasq here")
	}
	for text, bad := range map[string]bool{
		"port=0\ncname=a.lan,b.lan\n":                     false,
		"port=0\ncname=a.lan,b.lan\ncname=A.lan.,c.lan\n": true,
		"port=0\ncname=a.lan,b.lan\ncname=b.lan,a.lan\n":  true,
	} {
		path := filepath.Join(t.TempDir(), "t.conf")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		why, err := testDnsmasqConfig(path)
		if err != nil || (why != "") != bad {
			t.Errorf("%q: why %q err %v, want refused=%v", text, why, err, bad)
		}
	}
}

func TestNoteOwnDHCPUnused(t *testing.T) {
	t.Parallel()
	scope := config.ScopeConfig{Parent: "ens19", VLANID: 10, VIP: "10.0.0.1/24", NodeIP: "10.0.0.2/24", Gateway: "10.0.0.1",
		DHCPRange: [2]string{"10.0.0.100", "10.0.0.200"}, DHCPLocalServer: true}
	bad := scope
	bad.Reservations = []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.0.5"}, {MAC: "02:00:00:00:00:02", IP: "10.0.0.5"}}
	a := &Agent{}
	a.noteOwnDHCPUnused(config.Cluster{Scopes: map[string]config.ScopeConfig{"good": scope, "bad": bad}})
	got := a.RefusedConfigs()
	if len(got) != 1 || !strings.HasPrefix(got[0], "scope bad: own_dhcp_unused ") || !strings.Contains(got[0], "reserved twice") {
		t.Fatalf("got %v", got)
	}
	a.noteOwnDHCPUnused(config.Cluster{Scopes: map[string]config.ScopeConfig{"bad": scope}})
	if got := a.RefusedConfigs(); len(got) != 0 {
		t.Errorf("after the repair: %v", got)
	}
}
