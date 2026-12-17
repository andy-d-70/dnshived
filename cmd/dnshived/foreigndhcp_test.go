// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"testing"
)

type fakeRelayStatus struct {
	raw string
	err error
}

func (f fakeRelayStatus) Status() (json.RawMessage, error) { return json.RawMessage(f.raw), f.err }

func TestForeignDHCPListsRecentServers(t *testing.T) {
	w := &foreignDHCPWatch{relay: fakeRelayStatus{raw: `{"vlans":{
		"e.10":{"watch":{"foreign_server":"192.0.2.2","foreign_age_secs":30,"scope":"lan"}},
		"e.20":{"watch":{"foreign_server":"192.0.2.9","foreign_age_secs":3600,"scope":"old"}},
		"e.30":{"watch":{"scope":"quiet"}}}}`}}
	got := w.list()
	if len(got) != 1 || got[0] != (foreignDHCPServer{Scope: "lan", Server: "192.0.2.2", AgeSecs: 30}) {
		t.Errorf("got %+v", got)
	}
	if got := (&foreignDHCPWatch{relay: fakeRelayStatus{err: errors.New("no relay")}}).list(); got != nil {
		t.Errorf("without a relay: %+v", got)
	}
}

func TestForeignDHCPListsUnanswered(t *testing.T) {
	w := &foreignDHCPWatch{relay: fakeRelayStatus{raw: `{"vlans":{
		"e.20":{"watch":{"alarm":true,"scope":"b"}},
		"e.10":{"watch":{"alarm":true,"scope":"a"}},
		"e.30":{"watch":{"scope":"quiet"}}}}`}}
	if got := w.unanswered(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("got %v", got)
	}
}
