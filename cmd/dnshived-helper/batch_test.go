// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"dnshived/internal/vlanlink"
)

type batchFake struct {
	created       []vlanlink.Spec
	singleCreated []string
	deleted       []string
	singleDeleted []string
	createErr     map[string]error
	deleteErr     error
}

// fakeBatchHost points the batch code at a fake sysfs with trunk tp0 (index 7) and records what it would do.
func fakeBatchHost(t *testing.T, existing ...string) *batchFake {
	t.Helper()
	dir := t.TempDir()
	add := func(name, index string) {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name, "ifindex"), []byte(index+"\n"), 0o644)
		os.WriteFile(filepath.Join(dir, name, "flags"), []byte("0x1003\n"), 0o644)
	}
	add("tp0", "7")
	for _, n := range existing {
		add(n, "99")
	}
	vlans := filepath.Join(dir, "vlanconfig")
	os.WriteFile(vlans, []byte("VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\nold.name       | 40  | tp0\n"), 0o644)

	f := &batchFake{createErr: map[string]error{}}
	saved := []any{sysClassNet, vlanConfigPath, createLinks, deleteLinks, createSingle, deleteSingle, prepareTrunk, allowedScopes}
	t.Cleanup(func() {
		sysClassNet, vlanConfigPath = saved[0].(string), saved[1].(string)
		createLinks, deleteLinks = saved[2].(func([]vlanlink.Spec) []error), saved[3].(func([]string) error)
		createSingle, deleteSingle = saved[4].(func(Request) error), saved[5].(func(Request) error)
		prepareTrunk, allowedScopes = saved[6].(func(string)), saved[7].(map[string]bool)
	})
	sysClassNet, vlanConfigPath = dir, vlans
	prepareTrunk = func(string) {}
	allowedScopes = map[string]bool{"a": true, "b": true, "c": true}
	createLinks = func(specs []vlanlink.Spec) []error {
		errs := make([]error, len(specs))
		for i, s := range specs {
			f.created = append(f.created, s)
			errs[i] = f.createErr[s.Name]
		}
		return errs
	}
	deleteLinks = func(names []string) error { f.deleted = append(f.deleted, names...); return f.deleteErr }
	createSingle = func(r Request) error {
		f.singleCreated = append(f.singleCreated, r.Scope)
		if r.VLANID == 99 {
			return errors.New("boom")
		}
		return nil
	}
	deleteSingle = func(r Request) error { f.singleDeleted = append(f.singleDeleted, r.Scope); return nil }
	return f
}

func item(scope string, vlan int) InterfaceItem {
	return InterfaceItem{Scope: scope, Parent: "tp0", VLANID: vlan, NodeIP: "10.0.0.2/24"}
}

func TestCreateInterfacesNewOnesInOneBatch(t *testing.T) {
	f := fakeBatchHost(t)
	res := createInterfaces([]InterfaceItem{item("a", 10), item("b", 11)})
	if !reflect.DeepEqual(res, []string{"", ""}) || len(f.singleCreated) != 0 {
		t.Fatalf("results %q, single %v", res, f.singleCreated)
	}
	if len(f.created) != 2 || f.created[0].Name != "tp0.10" || f.created[0].Parent != 7 || f.created[0].VLANID != 10 || f.created[0].Addr.String() != "10.0.0.2/24" {
		t.Fatalf("specs %+v", f.created)
	}
}

func TestCreateInterfacesLeavesTheRestToTheSinglePath(t *testing.T) {
	f := fakeBatchHost(t, "tp0.10")
	f.createErr["tp0.12"] = errors.New("netlink says no")
	items := []InterfaceItem{
		item("a", 10), // exists
		item("b", 40), // VLAN taken under an old name
		item("c", 12), // netlink fails
		item("a", 0),  // untagged
		item("x", 13), // not allowed
		{Scope: "a", Parent: "bad name", VLANID: 14},
		item("b", 99), // single path fails
	}
	res := createInterfaces(items)
	if len(f.created) != 2 || f.created[0].Name != "tp0.12" || f.created[1].Name != "tp0.99" {
		t.Fatalf("specs %+v", f.created)
	}
	for i := range 4 {
		if res[i] != "" {
			t.Errorf("item %d: %q", i, res[i])
		}
	}
	if !strings.Contains(res[4], "not allowed") || res[5] == "" {
		t.Errorf("refusals: %q %q", res[4], res[5])
	}
	if !reflect.DeepEqual(f.singleCreated, []string{"a", "b", "a", "c"}) {
		t.Errorf("single path: %v", f.singleCreated)
	}
}

func TestCreateInterfacesReportsSinglePathError(t *testing.T) {
	f := fakeBatchHost(t, "tp0.99")
	res := createInterfaces([]InterfaceItem{item("a", 99)})
	if res[0] != "boom" || len(f.created) != 0 {
		t.Fatalf("results %q specs %+v", res, f.created)
	}
}

func TestDeleteInterfaces(t *testing.T) {
	f := fakeBatchHost(t)
	res := deleteInterfaces([]InterfaceItem{item("a", 10), item("x", 11), item("b", 0), item("c", 12)})
	if !reflect.DeepEqual(f.deleted, []string{"tp0.10", "tp0.12"}) || !reflect.DeepEqual(f.singleDeleted, []string{"b"}) {
		t.Fatalf("batch %v single %v", f.deleted, f.singleDeleted)
	}
	if res[0] != "" || !strings.Contains(res[1], "not allowed") || res[2] != "" || res[3] != "" {
		t.Fatalf("results %q", res)
	}
}

func TestDeleteInterfacesFallsBackOneByOne(t *testing.T) {
	f := fakeBatchHost(t)
	f.deleteErr = vlanlink.ErrGroupInUse
	res := deleteInterfaces([]InterfaceItem{item("a", 10), item("c", 12)})
	if !reflect.DeepEqual(res, []string{"", ""}) || !reflect.DeepEqual(f.singleDeleted, []string{"a", "c"}) {
		t.Fatalf("results %q single %v", res, f.singleDeleted)
	}
}
