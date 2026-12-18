// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/addrprobe"
)

type fakeClientsHelper struct{ calls []string }

func (f *fakeClientsHelper) CreateInterface(string, int, string) error {
	f.calls = append(f.calls, "create")
	return nil
}

func (f *fakeClientsHelper) DeleteInterface(string, int, string) error {
	f.calls = append(f.calls, "delete")
	return nil
}

func (f *fakeClientsHelper) ARPSweep(_ string, _ int, network, source string) ([]addrprobe.Host, error) {
	f.calls = append(f.calls, "sweep "+network+" "+source)
	return []addrprobe.Host{{IP: "10.0.10.5", MAC: "00:00:00:00:00:05"}}, nil
}

func TestVLANClients_ChecksThenSearchesAndCleansUp(t *testing.T) {
	fake := &fakeClientsHelper{}
	oldHelper, oldExists, oldSettle := newClientsHelper, ifaceExistsFn, vlanProbeSettle
	defer func() { newClientsHelper, ifaceExistsFn, vlanProbeSettle = oldHelper, oldExists, oldSettle }()
	newClientsHelper = func(string) vlanClientsHelper { return fake }
	ifaceExistsFn = func(string) (*net.Interface, error) { return nil, errors.New("not there") }
	vlanProbeSettle = 0
	cfg := &ProbeConfig{ProbeHelperSocket: "x", TrunkParents: []string{"ens19"}, KnownVLANsPath: t.TempDir() + "/known.json"}

	ask := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		vlanClientsHandler(cfg)(w, httptest.NewRequest(http.MethodPost, "/api/v1/vlan-clients", strings.NewReader(body)))
		return w
	}
	for name, body := range map[string]string{
		"not a trunk":    `{"interface":"eth9","vlan_id":10,"network":"10.0.10.0/24"}`,
		"untagged":       `{"interface":"ens19","vlan_id":0,"network":"10.0.10.0/24"}`,
		"too large":      `{"interface":"ens19","vlan_id":10,"network":"10.0.0.0/16"}`,
		"foreign source": `{"interface":"ens19","vlan_id":10,"network":"10.0.10.0/24","source":"10.0.11.1"}`,
	} {
		if w := ask(body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("a refused request reached the helper: %v", fake.calls)
	}
	w := ask(`{"interface":"ens19","vlan_id":10,"network":"10.0.10.0/24","source":"10.0.10.250"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "00:00:00:00:00:05") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := strings.Join(fake.calls, ","); got != "create,sweep 10.0.10.0/24 10.0.10.250,delete" {
		t.Fatalf("calls %q", got)
	}
}
