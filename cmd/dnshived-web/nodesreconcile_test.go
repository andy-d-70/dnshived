package main

import (
	"reflect"
	"testing"
)

func TestClusterNodeFixes(t *testing.T) {
	roles := map[string]string{"192.0.2.26:9443": "core-3", "192.0.2.51:9443": "core-3", "192.0.2.52:9443": "core-2", "192.0.2.55:9443": "core-1"}
	roleAt := func(a string) string { return roles[a] }
	st := func(role string, peers ...string) nodeStatus { return nodeStatus{Role: role, PeersVisible: peers} }
	tests := []struct {
		name     string
		list     []NodeConfig
		statuses map[string]nodeStatus
		want     map[string]string
	}{
		{"web list lost core-3, both cores name it",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}},
			map[string]nodeStatus{"core-1": st("core-1", "192.0.2.52:9443", "192.0.2.26:9443"), "core-2": st("core-2", "192.0.2.55:9443", "192.0.2.26:9443")},
			map[string]string{"core-3": "192.0.2.26:9443"}},
		{"stale address in the web list",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}, {Name: "core-3", Addr: "192.0.2.26:9443"}},
			map[string]nodeStatus{"core-1": st("core-1", "192.0.2.52:9443", "192.0.2.51:9443"), "core-2": st("core-2", "192.0.2.55:9443", "192.0.2.51:9443")},
			map[string]string{"core-3": "192.0.2.51:9443"}},
		{"list matches the cluster",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}, {Name: "core-3", Addr: "192.0.2.26:9443"}},
			map[string]nodeStatus{"core-1": st("core-1", "192.0.2.52:9443", "192.0.2.26:9443"), "core-2": st("core-2", "192.0.2.55:9443", "192.0.2.26:9443")},
			map[string]string{}},
		{"cores disagree: no change",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}},
			map[string]nodeStatus{"core-1": st("core-1", "192.0.2.52:9443", "192.0.2.26:9443"), "core-2": st("core-2", "192.0.2.55:9443")},
			map[string]string{}},
		{"the listed address is still named by the cores: keep it",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}, {Name: "core-3", Addr: "192.0.2.26:9443"}},
			map[string]nodeStatus{"core-1": st("core-1", "192.0.2.52:9443", "192.0.2.26:9443", "192.0.2.51:9443"), "core-2": st("core-2", "192.0.2.55:9443", "192.0.2.26:9443", "192.0.2.51:9443")},
			map[string]string{}},
		{"nobody answers",
			[]NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}},
			map[string]nodeStatus{},
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clusterNodeFixes(tt.list, tt.statuses, roleAt)
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("fixes = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestClusterNodeFixes_AnAnsweringCoresRoleIsNeverMoved(t *testing.T) {
	list := []NodeConfig{{Name: "core-1", Addr: "192.0.2.55:9443"}, {Name: "core-2", Addr: "192.0.2.52:9443"}}
	statuses := map[string]nodeStatus{
		"core-1": {Role: "core-1", PeersVisible: []string{"192.0.2.52:9443", "192.0.2.99:9443"}},
		"core-2": {Role: "core-2", PeersVisible: []string{"192.0.2.55:9443", "192.0.2.99:9443"}},
	}
	got := clusterNodeFixes(list, statuses, func(string) string { return "core-1" })
	if len(got) != 0 {
		t.Errorf("fixes = %v: an address claiming the role of an answering core must not move it", got)
	}
}
